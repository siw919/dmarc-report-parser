"""Command line: read DMARC aggregate reports and say who is sending as your domain."""
from __future__ import annotations

import argparse
import csv
import json
import os
import sys
from typing import List, Optional, Sequence, Tuple

from . import __version__
from .report import DomainTotal, Report, ReportError, aggregate, load

WEB_VERSION = "https://securexcel.com/tools/dmarc-report-analyzer"
SUFFIXES = (".xml", ".gz", ".zip")


def _files(paths: Sequence[str]) -> List[str]:
    """Expand directories into the report files inside them."""
    out = []
    for p in paths:
        if p == "-" or not os.path.isdir(p):
            out.append(p)
            continue
        for root, _dirs, names in os.walk(p):
            for n in sorted(names):
                if n.lower().endswith(SUFFIXES):
                    out.append(os.path.join(root, n))
    return out


def read_all(paths: Sequence[str]) -> Tuple[List[Report], List[str]]:
    """Read every file; collect problems instead of stopping at the first."""
    reports, problems = [], []
    for path in _files(paths):
        try:
            if path == "-":
                data, name = sys.stdin.buffer.read(), "stdin"
            else:
                with open(path, "rb") as fh:
                    data, name = fh.read(), path
            reports.extend(load(data, name))
        except ReportError as exc:
            problems.append(f"{path}: {exc}")
        except OSError as exc:
            problems.append(f"{path}: {exc.strerror or exc}")
    return reports, problems


# --------------------------------------------------------------------------
# output
# --------------------------------------------------------------------------

def _day(dt) -> str:
    return dt.strftime("%Y-%m-%d") if dt else "?"


def _join(values, limit: int = 2) -> str:
    items = sorted(values)
    if not items:
        return "-"
    more = f" +{len(items) - limit}" if len(items) > limit else ""
    return ", ".join(items[:limit]) + more


def _table(rows: List[List[str]], right: Sequence[int] = ()) -> List[str]:
    widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    lines = []
    for row in rows:
        cells = [c.rjust(w) if i in right else c.ljust(w)
                 for i, (c, w) in enumerate(zip(row, widths))]
        lines.append("  " + "  ".join(cells).rstrip())
    return lines


def findings(d: DomainTotal) -> List[str]:
    """The points that matter, worst first, in plain English."""
    out = []
    fails = d.failing_senders()
    if fails:
        out.append(
            f"{d.failing:,} of {d.messages:,} messages failed DMARC, from "
            f"{len(fails)} IP{'s' if len(fails) != 1 else ''}. Each one is either "
            "someone spoofing the domain or a service of your own that is not "
            "set up for SPF or DKIM yet. Find out which before you enforce.")
    else:
        out.append(f"All {d.messages:,} messages passed DMARC.")
    if not d.policies or any(p.startswith("p=none") for p in d.policies):
        out.append("The policy is p=none, so failing mail is still delivered. "
                   "Move to quarantine or reject once every real sender passes.")
    elif fails:
        out.append("The policy is enforced, so the failing mail above was "
                   "quarantined or rejected. If any of it is yours, it is being lost.")
    return out


def render_text(domains: List[DomainTotal], top: int, show_passing: bool) -> str:
    lines = []
    for d in domains:
        lines.append(f"{d.domain or '(no domain)'}: {d.messages:,} messages, "
                     f"{d.pass_rate:.1f}% passed DMARC")
        lines.append(f"  {d.reports} report{'s' if d.reports != 1 else ''} from "
                     f"{_join(d.reporters, 4)}, {_day(d.begin)} to {_day(d.end)}, "
                     f"policy {_join(d.policies, 3)}")
        for f in findings(d):
            lines.append(f"  * {f}")
        groups = [("Failing senders", d.failing_senders())]
        if show_passing:
            groups.append(("Passing senders", d.passing_senders()))
        for title, senders in groups:
            if not senders:
                continue
            lines.append("")
            lines.append(f"  {title}" + (f" (top {top} of {len(senders)})"
                                         if len(senders) > top else ""))
            rows = [["IP", "Messages", "Failed", "From", "DKIM domain",
                     "SPF domain", "Reported by"]]
            for s in senders[:top]:
                rows.append([s.ip, f"{s.messages:,}", f"{s.failing:,}",
                             _join(s.header_from), _join(s.dkim_domains),
                             _join(s.spf_domains), _join(s.reporters)])
            lines.extend(_table(rows, right=(1, 2)))
        lines.append("")
    lines.append(f"Prefer a browser? Paste a report at {WEB_VERSION}")
    return "\n".join(lines)


def render_json(domains: List[DomainTotal]) -> str:
    def sender(s):
        return {"ip": s.ip, "messages": s.messages, "passing": s.passing,
                "failing": s.failing, "header_from": sorted(s.header_from),
                "dkim_domains": sorted(s.dkim_domains),
                "spf_domains": sorted(s.spf_domains),
                "reporters": sorted(s.reporters)}

    return json.dumps([{
        "domain": d.domain,
        "reports": d.reports,
        "reporters": sorted(d.reporters),
        "begin": d.begin.isoformat() if d.begin else None,
        "end": d.end.isoformat() if d.end else None,
        "policies": sorted(d.policies),
        "messages": d.messages,
        "passing": d.passing,
        "failing": d.failing,
        "pass_rate": round(d.pass_rate, 2),
        "senders": [sender(s) for s in d.failing_senders() + d.passing_senders()],
    } for d in domains], indent=2)


CSV_FIELDS = ["file", "reporter", "report_id", "begin", "end", "domain", "policy",
              "source_ip", "count", "disposition", "dmarc", "dkim_aligned",
              "spf_aligned", "header_from", "dkim_domain", "dkim_result",
              "spf_domain", "spf_result"]


def write_csv(reports: List[Report], out) -> None:
    """One row per report record: the raw data, for a spreadsheet."""
    w = csv.writer(out)
    w.writerow(CSV_FIELDS)
    for r in reports:
        for s in r.sources:
            w.writerow([r.filename, r.org, r.report_id, _day(r.begin), _day(r.end),
                        r.domain, r.p, s.ip, s.count, s.disposition,
                        "pass" if s.aligned else "fail", s.dkim, s.spf,
                        s.header_from, s.dkim_domain, s.dkim_result,
                        s.spf_domain, s.spf_result])


# --------------------------------------------------------------------------
# entry point
# --------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="dmarc-report",
        description="Read DMARC aggregate (rua) reports and show who is sending "
                    "mail as your domain. Accepts .xml, .xml.gz and .zip files as "
                    "they arrive from Google, Microsoft, Yahoo and others, or "
                    "whole folders of them.",
        epilog=f"A browser version: {WEB_VERSION}")
    p.add_argument("paths", nargs="+",
                   help="report files or folders; use - to read one report from stdin")
    p.add_argument("-f", "--format", choices=("text", "json", "csv"), default="text",
                   help="text summary (default), JSON totals, or CSV of every record")
    p.add_argument("--top", type=int, default=20,
                   help="how many senders to list per group in text output (default 20)")
    p.add_argument("--passing", action="store_true",
                   help="also list the senders that pass, in text output")
    p.add_argument("--fail-under", type=float, metavar="PERCENT",
                   help="exit with status 2 if any domain's DMARC pass rate is below "
                        "PERCENT, for use in cron jobs and CI")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    reports, problems = read_all(args.paths)
    for msg in problems:
        print(f"skipped {msg}", file=sys.stderr)
    if not reports:
        print("No reports could be read.", file=sys.stderr)
        return 1

    domains = aggregate(reports)
    if args.format == "csv":
        write_csv(reports, sys.stdout)
    elif args.format == "json":
        print(render_json(domains))
    else:
        print(render_text(domains, max(1, args.top), args.passing))

    if args.fail_under is not None and any(d.pass_rate < args.fail_under for d in domains):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
