#!/usr/bin/env python3
"""Audit outbound email authentication DNS (SPF, DMARC, DKIM) for risconlabs.com.

Prints current DNS records and exact Cloudflare DNS records required before
sending institutional dry-lab outreach to partner academic medical center
gateways.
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
    for sel in ("cf-bounce", "google", "cf2024-1", "default", "selector1", "selector2", "s1", "k1", "resend", "mail"):
        recs = dig_txt(f"{sel}._domainkey.{domain}")
        if recs:
            dkim_found[sel] = recs

    bounce_spf_records = [r for r in dig_txt(f"cf-bounce.{domain}") if "v=spf1" in r.lower()]

    dmarc_policy = None
    for rec in dmarc_records:
        low = rec.lower()
        for pol in ("reject", "quarantine", "none"):
            if f"p={pol}" in low:
                dmarc_policy = pol
                break

    custom_outbound_dkim = any(sel in dkim_found for sel in ("cf-bounce", "google", "resend", "selector1", "s1", "k1"))
    report = {
        "domain": domain,
        "spf_ok": len(spf_records) == 1,
        "spf_records": spf_records,
        "bounce_spf_ok": len(bounce_spf_records) == 1,
        "bounce_spf_records": bounce_spf_records,
        "dmarc_ok": len(dmarc_records) == 1,
        "dmarc_policy": dmarc_policy,
        "dmarc_records": dmarc_records,
        "dkim_selectors_found": list(dkim_found.keys()),
        "cloudflare_email_sending_dkim_ok": "cf-bounce" in dkim_found,
        "google_workspace_dkim_ok": "google" in dkim_found,
        "custom_outbound_dkim_ok": custom_outbound_dkim,
        "safe_monitoring_dmarc_ok": len(spf_records) == 1 and len(dmarc_records) == 1 and dmarc_policy in ("none", "quarantine", "reject"),
        "ready_for_hospital_outreach": len(spf_records) == 1 and len(dmarc_records) == 1 and custom_outbound_dkim and dmarc_policy in ("quarantine", "reject"),
        "alignment_warning": (
            "Outbound custom-domain DKIM is not active yet (cf2024-1 covers Cloudflare Email Routing only). "
            "Keep _dmarc at p=none while relaying via personal smtp.gmail.com; upgrade to p=quarantine ONLY "
            "after migrating outbound SMTP to a d=risconlabs.com DKIM-signing provider (Cloudflare Email Sending / Google Workspace / AWS SES / Resend)."
            if not custom_outbound_dkim else (
                "Custom outbound DKIM is active; upgrade _dmarc from p=none to p=quarantine or p=reject to enforce DMARC."
                if dmarc_policy == "none" else None
            )
        ),
        "recommended_cloudflare_records": [
            {
                "type": "TXT",
                "name": f"_dmarc.{domain}",
                "content": f"v=DMARC1; p={'quarantine' if custom_outbound_dkim else 'none'}; pct=100; rua=mailto:alex@{domain}; adkim=r; aspf=r;",
                "note": "Start at p=none until outbound custom-domain DKIM is live; upgrade to p=quarantine once DKIM d=risconlabs.com passes.",
            },
            {
                "type": "TXT",
                "name": f"google._domainkey.{domain}",
                "content": "<Paste RSA 2048-bit public key generated in Google Workspace Admin or custom outbound SMTP provider DKIM records>",
                "note": "Required for aligned DKIM (d=risconlabs.com) before enforcing DMARC p=quarantine.",
            },
        ],
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if report["safe_monitoring_dmarc_ok"] else 2


if __name__ == "__main__":
    sys.exit(main())
