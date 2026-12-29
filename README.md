# Testied — Universal Cryptographic Evidence & Multi-Decade Preservation Protocol for All Medical Records

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25403850.svg)](https://doi.org/10.5281/zenodo.25403850)

- **Live Site:** https://testied.risconlabs.com (EN / KO / FR / ES / DE / ZH / JA)
- **Offline Air-Gapped Verifier:** https://testied.risconlabs.com/verifier/ (`CSP connect-src 'none'`, 0 bytes network egress)
- **Partner Charter & Responsibility Boundary:** https://testied.risconlabs.com/partner-charter/ ([docs/RESPONSIBILITY_BOUNDARY_v1.md](docs/RESPONSIBILITY_BOUNDARY_v1.md))
- **Zenodo Archival DOI (Concept / Latest):** [`10.5281/zenodo.25403850`](https://doi.org/10.5281/zenodo.25403850) ([CITATION.cff](CITATION.cff))
- **License:** [Apache License 2.0](LICENSE) · [NOTICE](NOTICE) · [SECURITY.md](SECURITY.md) · [SBOM.spdx.json](SBOM.spdx.json)
- **Founder:** Byung Chul (Alex) Lee (ORCID: [0009-0009-6157-1839](https://orcid.org/0009-0009-6157-1839)) · Contracting Entity: RISCON Co., Ltd. (주식회사 리스콘)

---

## What Testied Covers — All Medical Records Across the Hospital Lifecycle

Testied is a **non-custodial, dry-lab cryptographic evidence and archival-preservation protocol for ALL medical and clinical records**, operating under a **Peer-to-Peer Co-Protocol** (0% commercial license billing; zero patient PHI handled by RISCON):

1. **Core Clinical & EHR Records:** Progress notes, clinical orders, nursing documentation, medication administration (BCMA), surgery/anesthesia/OR logs, ICU/ward telemetry, obstetrics (CTG/DDI), restraints/seclusion, and append-only clinical amendments (`Historical Evidence View` + `Current Clinical View`). The interactive ward, delivery, OR, restraint, seclusion, and CCTV rooms on the site serve as live, verifiable demonstration modules of this universal protocol.
2. **Diagnostics, Lab, Pathology, Imaging & Genomics Provenance:** Local partner-enclave `FHIR R4` (`AuditEvent`, `Provenance`, `Consent`) HMAC anchoring with hard Track-C blocking (`42 CFR Part 2`, psychotherapy notes, raw genomic data) and tree-head-only external export.
3. **Clinical AI & Decision-Support Governance:** `GALENOS` dry-lab evaluation receipts (`galenos-dsi-assurance-evidence/v1`), voluntary FAVES governance vocabulary (post-HTI-5), EU AI Act Art. 12 (provider) vs Art. 26(6) (deployer) logging separation, and `BURNED` holdout locks.
4. **Multi-Decade Preservation & Legal Hold:**
   - **IETF RFC 4998 §5.2 ERS Renewal:** Live Timestamp Renewal (DigiCert) + SHA-384 Hash-Tree Renewal (Certum) over archived FreeTSA ledgers, independently cross-verified via `asn1crypto`.
   - **Post-Quantum Hybrid Signatures:** Native OpenSSL 4.1.0 **Ed25519 (RFC 8032) + ML-DSA-65 (NIST FIPS 204) + SLH-DSA-SHA2-128s (NIST FIPS 205)** dual-unforgeability engine (`tools/pqc_hybrid_signer.py`).
   - **Z3 SMT Formal Safety Models (`18/18`):** `INV-01..18` proved UNSAT with non-vacuous counterexamples (`tools/verify_invariants_z3.py`, `data/formal/z3-invariants-receipt.json`).
   - **Separated Remote Key-Custody Signing Service:** Crash-safe SQLite WAL append-only signing log enforcing monotonic hash-extension, fork/rollback rejection with signed equivocation alerts, loopback HTTP API, and pluggable PKCS#11 HSM / Cloud KMS adapter contracts (`tools/remote_kms_signer.py`).
   - **Fail-Closed 7-Field Evidence Lock v1:** Raw/metadata dual-hash separation, verbatim byte-range quote check, duplicate-key-rejecting strict JSON parser, and post-decode NFKC Track-C hard block (`tools/evidence_lock_v1.py`).
   - **High-Throughput C11 ZIP-215 / RFC 6962 Clinical Audit Verifier:** Streaming `O(log N)` Merkle frontier and Pippenger-batched Ed25519 verification with fail-closed bisection (`tools/sota/testied_fast_verifier.c`), measured on an independent 8,287-record multi-hospital holdout (`data/formal/sota-verifier-holdout-receipt.json`: `3.16×` vs upstream `ed25519consensus v0.2.0`, `5.98×` vs Go 1.27.3, `11.93×` vs OpenSSL 4.1.0 hash-map, `0` parity errors across 17 adversarial fault classes × 3 repeats and 2 ZIP-215 re-signed torsion conformance blocks).
   - **C2SP `tlog-witness` 3-of-4 & `<=60s` Micro-Batch Protocol:** Peer cosigning protocol (`tools/tlog_witness_protocol.py`, single-operator simulation honestly disclosed until ≥3 independent external partner institutions deploy witness nodes).
   - **Independent Exit Bundle:** Air-gapped reproduction archive (`tools/build_exit_bundle.py`) enabling offline verification with zero dependency on RISCON servers.

---

## Quick Offline Verification (Zero Network Egress)

```bash
# 1. Verify synthetic clinical sandbox bundle (RFC 6962 + Ed25519)
python3 public/verify/testied_verify.py public/data/clinical-sandbox-checkpoint.json \
  --key 083334f0e21005d84f8eaa7bd2fc5c474698ba24d880a2061502f4d419fd72cf

# 2. Verify RFC 4998 §5.2 ERS Timestamp + SHA-384 Hash-Tree Renewal offline
python3 public/verify/testied_verify.py public/data/sample-ledger.json \
  --ers public/data/ers/sample-ledger-renewal.ers \
  --freetsa-ca public/data/keys/tsa/freetsa_cacert.pub.pem \
  --freetsa-tsa-crt public/data/keys/tsa/freetsa_tsa.crt \
  --digicert-ca public/data/keys/tsa/digicert_root_g4.pub.pem \
  --certum-ca public/data/keys/tsa/certum_trusted_network_ca.pub.pem --json

# 3. Verify GALENOS DSI self-attested reference exemplar (and test negative tamper vectors)
python3 public/verify/testied_verify.py public/data/dsi/galenos-dsi-assurance-evidence-v1.json --dsi --json

# 4. Run full automated verification suites
node tools/check_site.mjs --self-contained
node --test tests/
uv run --offline --python 3.11 --with cryptography --with asn1crypto --with z3-solver \
  python -B -m unittest discover -s tests -p "test_*.py"
```

---

## Repository Map

| Path | Description |
|---|---|
| `public/` | Static site (EN/KO + 5 Edge SSR locales), air-gapped `/verifier/`, `/partner-charter/`, positive/negative verification corpus, PQC demo receipt |
| `public/verify/testied_verify.py` | Standalone zero-trust CLI verifier (ledger, clinical sandbox, RFC 4998 ERS, GALENOS DSI) |
| `tools/ers_rfc4998.py` & `tools/verify_ers_independent.py` | Primary and independent 2nd-implementation (`asn1crypto`) RFC 4998 ERS verifiers |
| `tools/pqc_hybrid_signer.py` | Real OpenSSL 4.1.0 Ed25519 + ML-DSA-65 (FIPS 204) + SLH-DSA-SHA2-128s (FIPS 205) hybrid signer/verifier |
| `tools/verify_invariants_z3.py` | Z3 SMT formal safety verification suite (`INV-01..18`) |
| `tools/remote_kms_signer.py` | Separated remote key-custody signing service (SQLite WAL append-only log, fork/rollback guard, HSM/Cloud KMS adapters, offline verifier) |
| `tools/evidence_lock_v1.py` | Fail-closed 7-field Evidence Lock v1 & strict JSON/Track-C verifier |
| `tools/pbr/` | Packs the CC0 surface scans, the fixed metal parts and the renderer of the home page's 3D bench; licence guard for raw and Fab files |
| `tools/sota/` | High-throughput C11 ZIP-215 / RFC 6962 verifier & external strong-baseline benchmark harness |
| `tools/tlog_witness_protocol.py` | C2SP `tlog-witness` 3-of-4 cosigner & `<=60s` micro-batch protocol |
| `tools/clinical_protocol_v1.py` & `tools/fhir_r4_adapter.py` | Enclave HMAC commitments, dual-view clinical amendments, FRCP 37(e) legal hold gate, FHIR R4 adapter |
| `rules/` & `tools/rulepack_conformance.py` | Non-authoritative jurisdiction templates/skeletons (US/KR/EU/JP/SG) & partner conformance validator |
| `docs/RESPONSIBILITY_BOUNDARY_v1.md` | Founder-approved Partner Charter & Responsibility Boundary |

---

## Intended-Use & Honesty Notice
- Testied is **not** a medical device (non-SaMD), **not** clinical decision support (non-CDS), and holds **0 regulatory clearances** and **0 real hospital PHI records**.
- All sample keys in this repository are tagged `DEMO-KEY-NOT-FOR-PRODUCTION`.
- External multi-institution witness deployment, independent 3rd-party cryptographic audit, and eIDAS QTSP qualified archiving remain explicitly tracked as external/partner milestones.
