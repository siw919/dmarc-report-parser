"""Read DMARC aggregate (rua) reports safely and summarize them.

A DMARC aggregate report is the daily XML file a mailbox provider (Google,
Microsoft, Yahoo and others) sends to the address in a domain's ``rua=`` tag.
For each sending IP it says how many messages claimed to come from the domain
and whether they passed SPF, DKIM and DMARC alignment. Reading the reports
tells you who is sending mail as your domain: your own services, and anyone
spoofing you.

The input is untrusted: reports arrive by email from anyone who can send to
your rua address. The standard library has no ``defusedxml``, so the defenses
are written out here:

* a size cap on the XML and on every decompressed file, so a large or
  "zip bomb" attachment cannot exhaust memory;
* a cap on how many files a single ZIP may contain;
* a refusal of any document that declares a DTD or an entity
  (``<!DOCTYPE`` / ``<!ENTITY``). Those are the routes for XXE and for
  "billion laughs" expansion, and a genuine aggregate report has neither;
* ZIP members are read in memory and never extracted to disk, so a crafted
  path inside an archive cannot write anywhere.

With those in place, ``xml.etree.ElementTree`` only ever parses a bounded,
entity-free document.
"""
from __future__ import annotations

import gzip
import io
import re
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Iterable, List, Optional

# A report for a busy domain is tens to a few hundred KB. Ten MB is far above
# anything real and still quick to parse.
MAX_XML_BYTES = 10_000_000
# A ZIP from a reporter holds one XML file. Allow a few, refuse an archive
# that is really a bundle of thousands.
MAX_ZIP_MEMBERS = 20

_DTD = re.compile(rb"<!(?:DOCTYPE|ENTITY)", re.I)
_GZIP_MAGIC = b"\x1f\x8b"
_ZIP_MAGIC = b"PK\x03\x04"


class ReportError(ValueError):
    """Input that cannot be read as a report: empty, too big, unsafe or the wrong shape."""


@dataclass
class Source:
    """One <record>: a sending IP and what happened to its mail."""

    ip: str
    count: int
    disposition: str        # what the receiver did: none, quarantine or reject
    dkim: str               # DMARC-evaluated DKIM alignment: pass or fail
    spf: str                # DMARC-evaluated SPF alignment: pass or fail
    header_from: str = ""   # the From: domain the messages showed
    dkim_domain: str = ""   # the domain the DKIM signature was for
    dkim_result: str = ""   # the raw DKIM result, before alignment
    spf_domain: str = ""    # the domain SPF checked (the envelope sender)
    spf_result: str = ""    # the raw SPF result, before alignment

    @property
    def aligned(self) -> bool:
        """DMARC passes when SPF or DKIM aligns. It does not need both."""
        return self.dkim == "pass" or self.spf == "pass"


@dataclass
class Report:
    """One aggregate report: who sent it, for which domain and period, and its rows."""

    org: str
    report_id: str
    begin: Optional[datetime]
    end: Optional[datetime]
    domain: str
    p: str
    sp: str
    adkim: str
    aspf: str
    pct: int
    sources: List[Source] = field(default_factory=list)
    filename: str = ""

    @property
    def total(self) -> int:
        return sum(s.count for s in self.sources)

    @property
    def passing(self) -> int:
        return sum(s.count for s in self.sources if s.aligned)

    @property
    def failing(self) -> int:
        return self.total - self.passing


# --------------------------------------------------------------------------
# reading files
# --------------------------------------------------------------------------

def _capped(stream, limit: int, what: str) -> bytes:
    data = stream.read(limit + 1)
    if len(data) > limit:
        raise ReportError(
            f"{what} is larger than {limit // 1_000_000} MB once decompressed. "
            "A real aggregate report is far smaller, so it was not read.")
    return data


def xml_documents(data: bytes, name: str = "input") -> List[bytes]:
    """Return the XML document(s) inside raw bytes: plain XML, gzip or ZIP.

    The format is decided by the file's first bytes, not its name, because
    reporters are not consistent about extensions.
    """
    if data.startswith(_GZIP_MAGIC):
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
            try:
                return [_capped(gz, MAX_XML_BYTES, name)]
            except (OSError, EOFError) as exc:
                raise ReportError(f"{name} is not a readable gzip file.") from exc

    if data.startswith(_ZIP_MAGIC):
        try:
            zf = zipfile.ZipFile(io.BytesIO(data))
        except zipfile.BadZipFile as exc:
            raise ReportError(f"{name} is not a readable ZIP file.") from exc
        with zf:
            members = [m for m in zf.infolist()
                       if not m.is_dir() and m.filename.lower().endswith(".xml")]
            if len(zf.infolist()) > MAX_ZIP_MEMBERS:
                raise ReportError(
                    f"{name} holds {len(zf.infolist())} files. A reporter's ZIP "
                    "holds one, so it was not read.")
            if not members:
                raise ReportError(f"{name} contains no .xml file.")
            out = []
            for m in members:
                if m.file_size > MAX_XML_BYTES:
                    raise ReportError(
                        f"{m.filename} in {name} says it is {m.file_size:,} bytes "
                        "uncompressed, which is too large for a real report.")
                with zf.open(m) as fh:
                    out.append(_capped(fh, MAX_XML_BYTES, f"{m.filename} in {name}"))
            return out

    if len(data) > MAX_XML_BYTES:
        raise ReportError(f"{name} is larger than {MAX_XML_BYTES // 1_000_000} MB.")
    return [data]


def load(data: bytes, name: str = "input") -> List[Report]:
    """Parse every report inside one file's bytes."""
    reports = []
    for doc in xml_documents(data, name):
        report = parse(doc)
        report.filename = name
        reports.append(report)
    return reports


# --------------------------------------------------------------------------
# parsing one XML document
# --------------------------------------------------------------------------

def _ln(el) -> str:
    """Tag name without its namespace. Some reporters namespace the document."""
    tag = el.tag
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


def _find(el, name):
    if el is None:
        return None
    for child in el:
        if _ln(child) == name:
            return child
    return None


def _findall(el, name) -> list:
    return [c for c in el if _ln(c) == name] if el is not None else []


def _text(el, name: str, default: str = "") -> str:
    child = _find(el, name)
    if child is None or child.text is None:
        return default
    return child.text.strip() or default


def _int(value: str) -> int:
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return 0


def _epoch(value: str) -> Optional[datetime]:
    try:
        return datetime.fromtimestamp(int(value), tz=timezone.utc)
    except (TypeError, ValueError, OSError, OverflowError):
        return None


def parse(xml) -> Report:
    """Parse one aggregate report from XML text or bytes."""
    data = xml.encode("utf-8", "replace") if isinstance(xml, str) else bytes(xml or b"")
    data = data.strip()
    if not data:
        raise ReportError("The input is empty. An aggregate report starts with <feedback>.")
    if len(data) > MAX_XML_BYTES:
        raise ReportError(f"The XML is larger than {MAX_XML_BYTES // 1_000_000} MB.")
    if _DTD.search(data):
        raise ReportError(
            "The document declares a DTD or an XML entity, which a genuine DMARC "
            "report never does. It was not parsed, as a precaution.")
    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        raise ReportError(f"The input is not valid XML ({exc}).") from exc
    if _ln(root) != "feedback":
        raise ReportError("This is XML but not a DMARC aggregate report: the top "
                          "element should be <feedback>.")

    meta = _find(root, "report_metadata")
    pol = _find(root, "policy_published")
    span = _find(meta, "date_range")

    sources = []
    for rec in _findall(root, "record"):
        row = _find(rec, "row")
        if row is None:
            continue
        pe = _find(row, "policy_evaluated")
        ids = _find(rec, "identifiers")
        ar = _find(rec, "auth_results")
        dkim = _find(ar, "dkim")
        spf = _find(ar, "spf")
        sources.append(Source(
            ip=_text(row, "source_ip", "unknown"),
            count=_int(_text(row, "count", "0")),
            disposition=_text(pe, "disposition", "none").lower(),
            dkim=_text(pe, "dkim", "fail").lower(),
            spf=_text(pe, "spf", "fail").lower(),
            header_from=_text(ids, "header_from").lower(),
            dkim_domain=_text(dkim, "domain").lower(),
            dkim_result=_text(dkim, "result").lower(),
            spf_domain=_text(spf, "domain").lower(),
            spf_result=_text(spf, "result").lower(),
        ))
    if not sources:
        raise ReportError("This is a DMARC report but it has no <record> rows.")

    return Report(
        org=_text(meta, "org_name", "unknown reporter"),
        report_id=_text(meta, "report_id"),
        begin=_epoch(_text(span, "begin")),
        end=_epoch(_text(span, "end")),
        domain=_text(pol, "domain").lower(),
        p=_text(pol, "p").lower(),
        sp=_text(pol, "sp").lower(),
        adkim=_text(pol, "adkim", "r").lower(),
        aspf=_text(pol, "aspf", "r").lower(),
        pct=_int(_text(pol, "pct", "100")) if _find(pol, "pct") is not None else 100,
        sources=sources,
    )


# --------------------------------------------------------------------------
# combining many reports
# --------------------------------------------------------------------------

@dataclass
class SenderTotal:
    """All mail from one IP for one domain, across every report read."""

    domain: str
    ip: str
    messages: int = 0
    passing: int = 0
    header_from: set = field(default_factory=set)
    dkim_domains: set = field(default_factory=set)
    spf_domains: set = field(default_factory=set)
    reporters: set = field(default_factory=set)

    @property
    def failing(self) -> int:
        return self.messages - self.passing


@dataclass
class DomainTotal:
    """Everything the reports say about one domain."""

    domain: str
    policies: set = field(default_factory=set)
    reports: int = 0
    reporters: set = field(default_factory=set)
    begin: Optional[datetime] = None
    end: Optional[datetime] = None
    senders: dict = field(default_factory=dict)

    @property
    def messages(self) -> int:
        return sum(s.messages for s in self.senders.values())

    @property
    def passing(self) -> int:
        return sum(s.passing for s in self.senders.values())

    @property
    def failing(self) -> int:
        return self.messages - self.passing

    @property
    def pass_rate(self) -> float:
        return 100.0 * self.passing / self.messages if self.messages else 100.0

    def failing_senders(self) -> List[SenderTotal]:
        return sorted((s for s in self.senders.values() if s.failing),
                      key=lambda s: (-s.failing, s.ip))

    def passing_senders(self) -> List[SenderTotal]:
        return sorted((s for s in self.senders.values() if not s.failing),
                      key=lambda s: (-s.messages, s.ip))


def aggregate(reports: Iterable[Report]) -> List[DomainTotal]:
    """Combine reports into one total per domain, with mail grouped by sending IP.

    The same report can arrive twice (a forwarded copy, a re-sent day); a
    report is counted once per (reporter, report id).
    """
    domains = {}
    seen = set()
    for r in reports:
        key = (r.org, r.report_id)
        if r.report_id and key in seen:
            continue
        seen.add(key)
        d = domains.setdefault(r.domain, DomainTotal(r.domain))
        d.reports += 1
        d.reporters.add(r.org)
        if r.p:
            d.policies.add(f"p={r.p}" + (f" pct={r.pct}" if r.pct != 100 else ""))
        if r.begin and (d.begin is None or r.begin < d.begin):
            d.begin = r.begin
        if r.end and (d.end is None or r.end > d.end):
            d.end = r.end
        for s in r.sources:
            t = d.senders.setdefault(s.ip, SenderTotal(r.domain, s.ip))
            t.messages += s.count
            if s.aligned:
                t.passing += s.count
            for value, bucket in ((s.header_from, t.header_from),
                                  (s.dkim_domain, t.dkim_domains),
                                  (s.spf_domain, t.spf_domains)):
                if value:
                    bucket.add(value)
            t.reporters.add(r.org)
    return sorted(domains.values(), key=lambda d: (-d.messages, d.domain))
