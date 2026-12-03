"""The command line, run in-process against files on disk."""
from __future__ import annotations

import contextlib
import csv
import gzip
import io
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)

from dmarcreport import cli  # noqa: E402
from samples import report  # noqa: E402


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(list(argv))
    return code, out.getvalue(), err.getvalue()


class CLI(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        with open(os.path.join(self.dir, "google.xml"), "w") as fh:
            fh.write(report(org="google.com", report_id="g1"))
        with open(os.path.join(self.dir, "outlook.xml.gz"), "wb") as fh:
            fh.write(gzip.compress(report(org="Outlook.com", report_id="m1").encode()))
        with open(os.path.join(self.dir, "notes.txt"), "w") as fh:
            fh.write("not a report")

    def tearDown(self):
        self.tmp.cleanup()

    def test_text_names_the_failing_sender_and_the_policy_problem(self):
        code, out, _ = run(self.dir)
        self.assertEqual(code, 0)
        self.assertIn("example.com: 94 messages, 85.1% passed DMARC", out)
        self.assertIn("203.0.113.66", out)
        self.assertIn("p=none", out)
        self.assertNotIn("192.0.2.10", out)        # passing senders only on request
        self.assertIn("securexcel.com/tools/dmarc-report-analyzer", out)

    def test_passing_senders_are_listed_when_asked(self):
        _, out, _ = run(self.dir, "--passing")
        self.assertIn("192.0.2.10", out)

    def test_a_folder_reads_only_report_files(self):
        _, out, err = run(self.dir)
        self.assertIn("2 reports", out)
        self.assertNotIn("notes.txt", err)

    def test_json_totals(self):
        code, out, _ = run(self.dir, "-f", "json")
        (d,) = json.loads(out)
        self.assertEqual((d["messages"], d["failing"], d["reports"]), (94, 14, 2))
        self.assertEqual(d["senders"][0]["ip"], "203.0.113.66")

    def test_csv_has_one_row_per_record(self):
        _, out, _ = run(self.dir, "-f", "csv")
        rows = list(csv.DictReader(io.StringIO(out)))
        self.assertEqual(len(rows), 4)
        self.assertEqual({r["dmarc"] for r in rows}, {"pass", "fail"})
        self.assertEqual(rows[0]["dkim_domain"], "example.com")

    def test_fail_under_sets_exit_status_2(self):
        self.assertEqual(run(self.dir, "--fail-under", "90")[0], 2)
        self.assertEqual(run(self.dir, "--fail-under", "80")[0], 0)

    def test_a_bad_file_is_skipped_and_named_not_fatal(self):
        bad = os.path.join(self.dir, "bad.xml")
        with open(bad, "w") as fh:
            fh.write("<html/>")
        code, out, err = run(self.dir)
        self.assertEqual(code, 0)
        self.assertIn("skipped", err)
        self.assertIn("bad.xml", err)

    def test_nothing_readable_exits_1(self):
        code, _, err = run(os.path.join(self.dir, "missing.xml"))
        self.assertEqual(code, 1)
        self.assertIn("No reports", err)


if __name__ == "__main__":
    unittest.main()
