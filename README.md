# dmarc-report-parser

Read DMARC aggregate (rua) reports from the command line and see who is sending
mail as your domain.

Point it at the `.xml`, `.xml.gz` or `.zip` files that Google, Microsoft, Yahoo
and others send to your `rua=` address, or at a whole folder of them. It
combines the reports, groups the mail by sending IP and lists the senders that
fail DMARC first: those are either someone spoofing your domain or one of your
own services that still needs SPF or DKIM.

- Standard library only, Python 3.8 or newer (tested on 3.11 and 3.15). Nothing to configure.
- Reads plain XML, gzip and ZIP files. The format is detected from the file's
  bytes, so a mislabeled attachment still opens.
- Text summary, JSON totals or a CSV of every record.
- `--fail-under` exits with status 2 when the pass rate drops, for cron jobs and CI.
- Safe with untrusted input (see [Safety](#safety)).

Prefer a browser? The same parser runs as a free web page at
[securexcel.com/tools/dmarc-report-analyzer](https://securexcel.com/tools/dmarc-report-analyzer):
paste a report and read it as a table, no sign-up.

## Install

```bash
pipx install git+https://github.com/siw919/dmarc-report-parser
```

Or run it from a checkout without installing:

```bash
PYTHONPATH=src python3 -m dmarcreport examples/
```

## Usage

```bash
dmarc-report ~/Downloads/dmarc/                 # every report in a folder
dmarc-report report.xml.gz other.zip            # specific files
dmarc-report reports/ --passing                 # list passing senders too
dmarc-report reports/ -f json > totals.json     # totals per domain and sender
dmarc-report reports/ -f csv > records.csv      # every record, for a spreadsheet
dmarc-report reports/ --fail-under 98           # exit 2 if any domain is below 98%
gunzip -c report.xml.gz | dmarc-report -        # one report from stdin
```

Output for the two sample reports in `examples/`:

```text
example.com: 2,507 messages, 89.3% passed DMARC
  2 reports from Outlook.com, google.com, 2025-12-01 to 2025-12-02, policy p=none
  * 269 of 2,507 messages failed DMARC, from 2 IPs. Each one is either someone spoofing the domain or a service of your own that is not set up for SPF or DKIM yet. Find out which before you enforce.
  * The policy is p=none, so failing mail is still delivered. Move to quarantine or reject once every real sender passes.

  Failing senders
  IP            Messages  Failed  From         DKIM domain          SPF domain           Reported by
  198.51.100.7       212     212  example.com  example.com          bulk.example.net     Outlook.com
  203.0.113.66        57      57  example.com  spoofer.example.net  spoofer.example.net  google.com
```

## How it counts

- A message passes DMARC when SPF **or** DKIM passes *and aligns* with the
  From: domain. It does not need both. The verdict comes from each record's
  `policy_evaluated` element, which is the receiver's own DMARC result.
- The raw SPF and DKIM results and domains (`auth_results`) are kept as well,
  so you can see why an aligned check failed, for example a valid DKIM
  signature for a different domain.
- The same report received twice (same reporter and report ID) is counted once.
- Reports for different domains are kept apart.

## Safety

Aggregate reports arrive by email from anyone who can write to your rua
address, so the input is treated as hostile:

- Any document that declares a DTD or an entity (`<!DOCTYPE`, `<!ENTITY>`) is
  refused before parsing. Those are the routes for XXE and "billion laughs"
  attacks, and a genuine report never contains them.
- XML and every decompressed file are capped at 10 MB, so a gzip or ZIP
  bomb stops at the cap instead of filling memory.
- A ZIP may hold at most 20 files. Members are read in memory and never
  extracted, so a crafted path inside an archive cannot write to disk.

## Use it as a library

```python
import dmarcreport

reports = dmarcreport.load(open("report.xml.gz", "rb").read(), "report.xml.gz")
for domain in dmarcreport.aggregate(reports):
    print(domain.domain, f"{domain.pass_rate:.1f}%")
    for sender in domain.failing_senders():
        print("  ", sender.ip, sender.failing)
```

## Tests

```bash
python3 -m unittest discover -s tests
```

The sample reports use `example.com` and documentation IP ranges (RFC 5737),
so no real sender appears in this repository.

## License

MIT. Maintained by [SecureXcel](https://securexcel.com), which also publishes free
[DMARC](https://securexcel.com/tools/dmarc-check), SPF and DKIM checkers.
