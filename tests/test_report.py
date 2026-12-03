"""Parsing, safe file reading and aggregation."""
from __future__ import annotations

import gzip
import io
import os
import sys
import unittest
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)

import dmarcreport as dr  # noqa: E402
from dmarcreport import report as rp  # noqa: E402
from samples import report  # noqa: E402


def gz(text: str) -> bytes:
    return gzip.compress(text.encode())


def zipped(files) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, text in files:
            zf.writestr(name, text)
    return buf.getvalue()


class Parsing(unittest.TestCase):
    def test_reads_metadata_policy_and_rows(self):
        r = dr.parse(report())
        self.assertEqual(r.org, "google.com")
        self.assertEqual(r.report_id, "r1")
        self.assertEqual(r.domain, "example.com")
        self.assertEqual(r.p, "none")
        self.assertEqual(r.pct, 100)
        self.assertEqual(r.begin.year, 2025)
        self.assertEqual(len(r.sources), 2)

    def test_counts_by_dmarc_alignment(self):
        r = dr.parse(report())
        self.assertEqual((r.total, r.passing, r.failing), (47, 40, 7))

    def test_alignment_needs_only_one_of_spf_or_dkim(self):
        r = dr.parse(report(records=[("192.0.2.1", 5, "fail", "pass", "x", "x")]))
        self.assertEqual(r.failing, 0)

    def test_raw_auth_results_are_kept_next_to_the_aligned_verdict(self):
        s = dr.parse(report()).sources[1]
        self.assertEqual((s.dkim_domain, s.dkim_result), ("spoofer.example.net", "fail"))
        self.assertEqual((s.spf_domain, s.spf_result), ("spoofer.example.net", "fail"))

    def test_a_namespaced_report_is_read(self):
        r = dr.parse(report(ns="urn:ietf:params:xml:ns:dmarc-2.0"))
        self.assertEqual((r.domain, r.total), ("example.com", 47))

    def test_bytes_and_text_give_the_same_result(self):
        self.assertEqual(dr.parse(report().encode()).total, dr.parse(report()).total)


class Refusals(unittest.TestCase):
    def assertRefused(self, data, words):
        with self.assertRaises(dr.ReportError) as cm:
            dr.load(data if isinstance(data, bytes) else data.encode(), "t")
        self.assertIn(words, str(cm.exception))

    def test_a_dtd_or_entity_is_refused_before_parsing(self):
        xxe = ('<?xml version="1.0"?><!DOCTYPE feedback [<!ENTITY x SYSTEM '
               '"file:///etc/passwd">]><feedback><record><row><source_ip>&x;'
               '</source_ip><count>1</count></row></record></feedback>')
        self.assertRefused(xxe, "DTD")

    def test_an_entity_hidden_inside_a_gzip_is_refused_too(self):
        self.assertRefused(gz('<!DOCTYPE a [<!ENTITY b "c">]><feedback/>'), "DTD")

    def test_empty_input(self):
        self.assertRefused("   ", "empty")

    def test_not_xml(self):
        self.assertRefused("hello", "not valid XML")

    def test_xml_that_is_not_a_report(self):
        self.assertRefused("<html><body/></html>", "<feedback>")

    def test_a_report_with_no_records(self):
        self.assertRefused("<feedback><policy_published><domain>example.com"
                           "</domain></policy_published></feedback>", "no <record>")

    def test_a_gzip_bomb_stops_at_the_cap(self):
        old = rp.MAX_XML_BYTES
        rp.MAX_XML_BYTES = 1000
        try:
            self.assertRefused(gz("<feedback>" + " " * 5000 + "</feedback>"),
                               "decompressed")
        finally:
            rp.MAX_XML_BYTES = old

    def test_a_zip_member_that_claims_to_be_huge_is_not_opened(self):
        old = rp.MAX_XML_BYTES
        rp.MAX_XML_BYTES = 1000
        try:
            self.assertRefused(zipped([("r.xml", " " * 5000)]), "too large")
        finally:
            rp.MAX_XML_BYTES = old

    def test_a_zip_with_too_many_files_is_refused(self):
        files = [(f"r{i}.xml", report()) for i in range(rp.MAX_ZIP_MEMBERS + 1)]
        self.assertRefused(zipped(files), "files")

    def test_a_zip_without_xml_is_refused(self):
        self.assertRefused(zipped([("readme.txt", "hi")]), "no .xml")

    def test_a_corrupt_gzip_is_refused_cleanly(self):
        self.assertRefused(b"\x1f\x8b" + b"junk" * 10, "gzip")


class Containers(unittest.TestCase):
    def test_plain_gzip_and_zip_all_read_the_same_report(self):
        text = report()
        totals = [sum(r.total for r in dr.load(data, "t"))
                  for data in (text.encode(), gz(text), zipped([("a.xml", text)]))]
        self.assertEqual(totals, [47, 47, 47])

    def test_the_format_comes_from_the_bytes_not_the_name(self):
        self.assertEqual(dr.load(gz(report()), "report.xml")[0].total, 47)

    def test_a_zip_path_is_never_written_to_disk(self):
        reports = dr.load(zipped([("../../evil.xml", report())]), "t")
        self.assertEqual(reports[0].total, 47)
        self.assertFalse(os.path.exists(os.path.join(HERE, "..", "..", "evil.xml")))


class Aggregation(unittest.TestCase):
    def test_reports_combine_per_domain_and_per_ip(self):
        a = dr.parse(report(org="google.com", report_id="g1"))
        b = dr.parse(report(org="Outlook.com", report_id="m1", records=[
            ("192.0.2.10", 10, "pass", "pass", "example.com", "example.com"),
            ("198.51.100.7", 3, "fail", "fail", "example.com", "bulk.example.net")]))
        (d,) = dr.aggregate([a, b])
        self.assertEqual((d.messages, d.passing, d.failing), (60, 50, 10))
        self.assertEqual(d.reporters, {"google.com", "Outlook.com"})
        self.assertEqual([s.ip for s in d.failing_senders()], ["203.0.113.66", "198.51.100.7"])
        self.assertEqual(d.senders["192.0.2.10"].messages, 50)

    def test_the_same_report_twice_counts_once(self):
        r = dr.parse(report())
        (d,) = dr.aggregate([r, dr.parse(report())])
        self.assertEqual((d.reports, d.messages), (1, 47))

    def test_two_domains_stay_apart(self):
        out = dr.aggregate([dr.parse(report()),
                            dr.parse(report(domain="example.org", report_id="r2"))])
        self.assertEqual(sorted(d.domain for d in out), ["example.com", "example.org"])

    def test_the_date_range_spans_every_report(self):
        (d,) = dr.aggregate([dr.parse(report(report_id="1", begin=100, end=200)),
                             dr.parse(report(report_id="2", begin=50, end=300))])
        self.assertEqual((d.begin.timestamp(), d.end.timestamp()), (50, 300))

    def test_a_partial_policy_is_shown_with_its_pct(self):
        (d,) = dr.aggregate([dr.parse(report(p="quarantine", pct=25))])
        self.assertEqual(d.policies, {"p=quarantine pct=25"})


if __name__ == "__main__":
    unittest.main()
