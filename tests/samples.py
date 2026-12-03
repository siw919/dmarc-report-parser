"""Report fixtures. Domains are example.com/.net and every IP is from the
documentation ranges (RFC 5737), so no real sender appears here."""
from __future__ import annotations


def report(org="google.com", report_id="r1", begin=1764547200, end=1764633600,
           p="none", pct=None, records=None, domain="example.com", ns=""):
    if records is None:
        records = [("192.0.2.10", 40, "pass", "pass", "example.com", "example.com"),
                   ("203.0.113.66", 7, "fail", "fail", "spoofer.example.net",
                    "spoofer.example.net")]
    pct_xml = f"<pct>{pct}</pct>" if pct is not None else ""
    rows = "".join(f"""
  <record>
    <row>
      <source_ip>{ip}</source_ip><count>{count}</count>
      <policy_evaluated><disposition>none</disposition><dkim>{dkim}</dkim><spf>{spf}</spf></policy_evaluated>
    </row>
    <identifiers><header_from>{domain}</header_from></identifiers>
    <auth_results>
      <dkim><domain>{dkim_dom}</domain><result>{dkim}</result><selector>s1</selector></dkim>
      <spf><domain>{spf_dom}</domain><result>{spf}</result></spf>
    </auth_results>
  </record>""" for ip, count, dkim, spf, dkim_dom, spf_dom in records)
    xmlns = f' xmlns="{ns}"' if ns else ""
    return f"""<?xml version="1.0" encoding="UTF-8" ?>
<feedback{xmlns}>
  <report_metadata>
    <org_name>{org}</org_name>
    <email>dmarc-reports@{org}</email>
    <report_id>{report_id}</report_id>
    <date_range><begin>{begin}</begin><end>{end}</end></date_range>
  </report_metadata>
  <policy_published>
    <domain>{domain}</domain>
    <adkim>r</adkim><aspf>r</aspf><p>{p}</p><sp>{p}</sp>{pct_xml}
  </policy_published>{rows}
</feedback>"""
