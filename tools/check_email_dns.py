#!/usr/bin/env python3
"""Audit outbound email authentication DNS (SPF, DMARC, DKIM) for risconlabs.com.

Prints current DNS records and exact Cloudflare DNS records required before
sending institutional dry-lab outreach to @mayo.edu, @mit.edu, @stanford.edu,
@snuh.org, or @amc.seoul.kr.
"""
import json
import subprocess
import sys


def dig_txt(name):
    res = subprocess.run(["dig", "+short", "TXT", name], capture_output=True, text=True, timeout=8)
    return [line.strip() for line in res.stdout.splitlines() if line.strip()]


def main():
    domain = sys.argv[1] if len(sys.argv) > 1 else "risconlabs.com"
    spf_records = [r for r in dig_txt(domain) if "v=spf1" in r.lower()]
    dmarc_records = [r for r in dig_txt(f"_dmarc.{domain}") if "v=dmarc1" in r.lower()]
    dkim_found = {}
    for sel in ("google", "cf2024-1", "default", "selector1", "selector2", "s1", "k1", "resend", "mail"):
        recs = dig_txt(f"{sel}._domainkey.{domain}")
        if recs:
            dkim_found[sel] = recs

    report = {
        "domain": domain,
        "spf_ok": len(spf_records) == 1,
        "spf_records": spf_records,
        "dmarc_ok": len(dmarc_records) >= 1,
        "dmarc_records": dmarc_records,
        "dkim_selectors_found": list(dkim_found.keys()),
        "google_workspace_dkim_ok": "google" in dkim_found,
        "ready_for_hospital_outreach": len(spf_records) == 1 and len(dmarc_records) >= 1 and ("google" in dkim_found or len(dkim_found) >= 2),
        "recommended_cloudflare_records": [
            {
                "type": "TXT",
                "name": f"_dmarc.{domain}",
                "content": f"v=DMARC1; p=quarantine; pct=100; rua=mailto:alex@{domain}; adkim=r; aspf=r;",
                "note": "Required by hospital enterprise gateways (Proofpoint / Microsoft Defender) so cold academic emails are not quarantined.",
            },
            {
                "type": "TXT",
                "name": f"google._domainkey.{domain}",
                "content": "<Paste RSA 2048-bit public key generated in Google Workspace Admin -> Apps -> Gmail -> Authenticate email>",
                "note": "Required if sending outbound mail from alex@risconlabs.com via Google Workspace / Gmail SMTP (cf2024-1 only covers Cloudflare inbound routing).",
            },
        ],
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if report["ready_for_hospital_outreach"] else 2


if __name__ == "__main__":
    sys.exit(main())
