# Product Specification — Testied

## Platform & Stack
- Static HTML, CSS, and JavaScript in `public/`, served via Cloudflare Workers (`worker/index.mjs`, `wrangler.json`, custom domain `https://testied.risconlabs.com`) with zero runtime build step and 7-language support (`en`, `ko`, `fr`, `es`, `de`, `zh`, `ja`).
- Open-source license: **Apache License 2.0** ([LICENSE](LICENSE), [NOTICE](NOTICE), [SECURITY.md](SECURITY.md), [SBOM.spdx.json](SBOM.spdx.json)).
- Responsibility Boundary & Partner Charter: [docs/RESPONSIBILITY_BOUNDARY_v1.md](docs/RESPONSIBILITY_BOUNDARY_v1.md) (`/partner-charter/`, `/ko/partner-charter/`).

## Scope — All Hospital Medical Records
Testied is a **non-custodial, dry-lab cryptographic evidence, multi-decade archival renewal, and offline verification protocol covering all medical records** across the hospital lifecycle:
1. **Core EHR & Clinical Care:** Progress notes, clinical orders, nursing documentation, medication administration (BCMA), surgery/anesthesia/OR logs, ICU/ward telemetry, obstetrics (CTG/DDI), physical restraints, seclusion, and dual-view append-only clinical amendments (`Historical Evidence View` + `Current Clinical View`).
2. **Diagnostics, Labs, Pathology, Imaging & Genomics Provenance:** Partner-enclave `HL7 FHIR R4` (`AuditEvent`, `Provenance`, `Consent`) HMAC anchoring with hard Track-C blocking (`42 CFR Part 2`, psychotherapy notes, raw genomic data) and tree-head-only external export.
3. **Clinical AI & Decision-Support Governance:** `GALENOS` dry-lab evaluation receipts (`galenos-dsi-assurance-evidence/v1`), voluntary FAVES governance vocabulary (post-HTI-5), EU AI Act Art. 12 vs Art. 26(6) separation, and `BURNED` holdout locks.
4. **Multi-Decade Archival Preservation & Legal Hold:**
   - IETF RFC 4998 §5.2 ERS Timestamp Renewal (DigiCert) + SHA-384 Hash-Tree Renewal (Certum), independently cross-verified via `asn1crypto`.
   - Native OpenSSL 4.1.0 post-quantum hybrid signing: **Ed25519 (RFC 8032) + ML-DSA-65 (NIST FIPS 204) + SLH-DSA-SHA2-128s (NIST FIPS 205)**.
   - Z3 SMT formal safety models (`18/18`, `INV-01..18` UNSAT + non-vacuity checks), fail-closed 7-field Evidence Lock v1 (`tools/evidence_lock_v1.py`), separated Remote KMS Signing Service (`tools/remote_kms_signer.py`), and high-throughput C11 ZIP-215/RFC 6962 verifier (`tools/sota/testied_fast_verifier.c`).
   - Independent offline Exit Bundle (`tools/build_exit_bundle.py`) verifiable without RISCON servers.

## Governance & Cost-Only Compute Sponsorship Model
- **Peer-to-Peer Co-Protocol (2026-12-09 decision, Founder-approved 2026-12-19):** Testied takes **zero private dividend** and issues **no commercial license billing**. Institutions own their clinical data, enclaves, keys, and regulatory compliance across their own jurisdictions.
- Hospitals may participate through per-bed (Hospital-Wide Medical Record Ledger) or per-delivery-room (Delivery Ledger) at-cost compute sponsorship covering only actual AI orchestration cost and actual compute cost. Smaller hospitals (up to 300 beds) substitute a sponsorship request and **recommendation letter from a tertiary hospital**.
- An autonomous closed loop runs end to end: intake desk (free/disposable webmail rejected, PIPA privacy consent + self-service withdrawal/erasure) -> automated deterministic 7-language policy replies -> Cloudflare Email Routing DKIM/DMARC `bh=` verification -> immutable PII-free SHA-256 checkpoint batch -> atomic `db.batch` strict-FIFO self-staked compute pool allocation or institutional compute grant batching.
- **Key Custody Architecture:** Full medical records remain inside the partner hospital's server/enclave. Only cryptographic hashes or tree heads cross the boundary. The separated remote signing reference service (`tools/remote_kms_signer.py`) enforces monotonic extension on a SQLite WAL append-only signing log and exposes PKCS#11 HSM / Cloud KMS adapter contracts; live hospital FIPS 140-3 HSM/Cloud KMS production deployment and multi-party `tlog-witness` cosigning (`>=3` independent external institutions) remain explicitly marked as planned partner milestones.

## Boundaries & Honest Disclosure
- **Not a medical device:** Testied makes no sensors, performs no clinical diagnosis, and outputs no treatment recommendations. Regulatory clearance has not been sought or granted (`0` clearances claimed).
- **Zero fabricated external claims:** All demonstration ledgers, waveforms, 3D rooms, CCTV renders, and SIMUL staff profiles are 100% synthetic (`0` real patient PHI; `0` third-party hospital production deployments; `0` third-party external cryptographic audits completed to date).
- **Contracting Entity:** RISCON Co., Ltd. (주식회사 리스콘 · Business Registration No. `578-88-03643` · CEO Yoon Jeong (Claire) Kang · Busan, Republic of Korea) · Founder: Byung Chul (Alex) Lee (`ORCID: 0009-0009-6157-1839`).

## Product Principles
1. Record, never interpret: the ledger proves what happened and when, never clinical judgment.
2. Never refuse a fact, never invent one: statutory and monitoring gaps are sealed as gaps.
3. Trust nothing the ledger says about itself: keys, timestamps, and checkpoints are verified independently offline.
4. Measured is measured, target is target: never conflate dry-lab proofs with external deployments.
5. Accessibility: WCAG 2.2 AA, full keyboard navigation, and zero-network browser verification (`CSP connect-src 'none'`).
