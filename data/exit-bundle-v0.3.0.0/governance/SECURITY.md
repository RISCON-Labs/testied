# Security Policy & Coordinated Vulnerability Disclosure (CVD)

## Intended-Use Boundary
Testied is a **non-custodial, dry-lab cryptographic verification and archival-evidence protocol** for medical records.
It is **not** a medical device (non-SaMD), **not** clinical decision support (non-CDS), and does **not** receive, store, or transmit Protected Health Information (PHI).

## Reporting a Vulnerability
Please report security or cryptographic vulnerabilities responsibly in writing before public disclosure:
- **Primary Contact:** `alex@risconlabs.com` (Subject prefix: `[SECURITY-TESTIED]`)
- **Do NOT include real patient data (PHI) or hospital secrets in any vulnerability report.** Use synthetic fixtures only.

## Disclosure Timeline & Verification Commitments
1. **Acknowledgement:** Within 72 hours of receipt.
2. **Triage & Root-Cause Seal:** Confirmed findings are reproduced with failing negative vectors, fixed with regression tests, and recorded with public SHA-256 receipts.
3. **Key Scope Hygiene:** Demo keys in this repository are explicitly tagged `DEMO-KEY-NOT-FOR-PRODUCTION`. Never reuse demo keys in any hospital or production enclave.
4. **External Verification:** All public verification artifacts and standalone verifiers (`public/verify/testied_verify.py`, `tools/verify_ers_independent.py`, `tools/pqc_hybrid_signer.py`) execute offline with zero outbound network egress.
