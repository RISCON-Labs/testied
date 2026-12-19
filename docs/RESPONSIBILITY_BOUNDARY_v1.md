# Testied Responsibility Boundary & Partner Charter v1.0

> **STATUS:** `APPROVED_BY_FOUNDER_2026-12-19` · Published at `https://testied.risconlabs.com/partner-charter/` (EN) and `/ko/partner-charter/` (KO)
> **Open-Source License:** `Apache-2.0` (`LICENSE`)
> **Repository:** `https://github.com/RISCON-Labs/testied`
> **Founder:** Byung Chul (Alex) Lee (ORCID: `0009-0009-6157-1839`) · Contracting Entity: RISCON Co., Ltd. (주식회사 리스콘, Business Registration No. `578-88-03643`, CEO Yoon Jeong (Claire) Kang)

---

## 1. Core Positioning Statement

> **Equal partners. Institution-owned data and jurisdiction. Independently verifiable evidence across all medical records. Zero commercial license billing. No dependency on RISCON-hosted verification.**

This charter defines the engineering, cryptographic, and governance **Responsibility Boundary** between a dry-lab verification protocol producer (**RISCON Labs / RISCON Co., Ltd.**) and an independent healthcare or research partner institution. It establishes a peer-to-peer co-protocol — not a vendor-client SaaS relationship, not a Business Associate Agreement, and not legal advice.

---

## 2. Scope: All Medical Records Across the Hospital Lifecycle

Testied is designed for **all medical and clinical records**, not solely ward or delivery-room sensors:
1. **Core Clinical & EHR Records:** Progress notes, orders, nursing documentation, medication administration (BCMA), surgery/anesthesia/OR logs, ICU/ward telemetry, obstetrics/CTG/DDI, restraints/seclusion, and append-only clinical amendments (`Historical Evidence View` + `Current Clinical View`).
2. **Diagnostic, Lab, Pathology, Imaging & Genomics Provenance:** FHIR R4 `AuditEvent / Provenance / Consent` enclave anchoring with hard Track-C exclusion for restricted categories (`42 CFR Part 2`, psychotherapy notes, raw genomic files, raw OR video).
3. **Clinical AI & Decision-Support Governance:** `GALENOS` dry-lab evaluation receipts (`galenos-dsi-assurance-evidence/v1`), voluntary FAVES governance vocabulary (post-HTI-5), EU AI Act Art. 12 (provider) vs Art. 26(6) (deployer) logging separation, and `BURNED` holdout locks.
4. **Multi-Decade Preservation & Legal Hold:** `RFC 4998 §5.2` Timestamp & Hash-Tree Renewal, `Ed25519 + ML-DSA-65` (FIPS 204) + `SLH-DSA` (FIPS 205) post-quantum hybrid signing, `FRCP 37(e)` fail-closed legal-hold × destruction gate, and `C2SP tlog-witness` 3-of-4 peer witnessing.

---

## 3. Architectural Zero-PHI Condition (Not a Legal Waiver)

- RISCON Labs does **not** claim a contractual waiver from HIPAA, GDPR, PIPA, APPI, PDPA, or national health-data laws.
- Under this Dry-Lab Co-Protocol, RISCON Labs does **not** create, receive, maintain, or transmit Protected Health Information (PHI) or real patient records.
- For patient-derived institutional tracks (`Track A2`), **partner-keyed HMAC or 256-bit salted commitments remain strictly inside the partner institution's own operational log**; only aggregate cryptographic tree heads (`testied-enclave-tree-head/v1`) cross external boundaries.
- Salting or HMAC mitigates dictionary guessing only and does **not** constitute HIPAA 45 CFR §164.514(b) de-identification or GDPR anonymization.

---

## 4. Three-Way Responsibility Matrix

### A. RISCON Labs — Producer-Owned Obligations (Dry-Lab Neutral Core)
| Obligation | Concrete Mechanism & Status |
|---|---|
| **Intended-Use Boundary** | Non-medical-device (non-SaMD), non-CDS, non-custodial dry-lab cryptographic & formal verification protocol. |
| **Open-Source License & Specs** | `Apache-2.0` (`LICENSE`, `NOTICE`) with explicit patent grant; open positive & negative verification corpus (`RFC 4998 ERS`, `RFC 6962`, `ML-DSA-65/SLH-DSA`, `GALENOS DSI`, `FHIR R4`). |
| **Offline Verification & Formal Proofs** | Browser RAM verifier (`CSP connect-src 'none'`), standalone CLI (`testied_verify.py`), independent 2nd-implementation `asn1crypto` ERS verifier, and Z3 SMT safety model proofs (`INV-01..16`). |
| **Continuity Without RISCON** | **Independent Exit Bundle** (`MANIFEST.json`, standalone verifiers, archived public TSA CA roots, `REPRODUCE.sh`) guarantees offline verification and renewal even if RISCON servers or an initial TSA disappear. |
| **Producer Software Hygiene** | Versioned releases, `SBOM.spdx.json`, Coordinated Vulnerability Disclosure (`SECURITY.md`), honest `Implemented / Not Yet Built` status table, and manufacturer-side boundary notes (distinguishing UK `DCB0129` producer scope from `DCB0160` deployer scope). |
| **Economic Neutrality & Legal Entrenchment** | Zero commercial license billing; `0% private dividend` commitment approved by Founder (2026-12-19) with corporate articles amendment / foundation trust registration drafted and pending statutory registry filing. |

### B. Partner Institution — Institution-Owned Jurisdiction & Clinical Scope
| Obligation | Institutional Ownership |
|---|---|
| **Legal Role & National Compliance** | HIPAA Covered Entity, GDPR Controller, EU AI Act Deployer (`Art. 26(6)`), UK NHS `DCB0160`, KR Medical Service Act / PIPA, JP 3M2G / APPI, and SG HCSA / PDPA obligations remain solely with the operating institution. |
| **IRB, Ethics & Consent** | Institutional Review Board review, patient consent, and secondary-use authorizations. |
| **Enclave Hosting & Key Custody** | Local infrastructure, hospital HSM/KMS signing keys, access control, EHR integration, and security review (HECVAT/DPIA). |
| **Jurisdiction Rulepacks & Policy Parameters** | RISCON rulepacks are `NON_AUTHORITATIVE_REFERENCE` or `NON_AUTHORITATIVE_SKELETON`. Partner institutions directly author, approve, sign, and own local policy parameters (e.g., `42 CFR §482.13(e)(8)(iii)` non-violent restraint renewal intervals). |
| **Wet-Lab, Clinical Care & Legal Admissibility** | Clinical care, wet-lab validation, `FRCP 37(e)` legal-hold / destruction authorization, and judicial certifications (`FRE 902(13)/(14)`). |

### C. Joint Governance — Peer-to-Peer Co-Protocol
- **Partner-as-Witness (`C2SP tlog-witness`):** Partner institutions can run independent `tlog-witness` cosigner slots under a `3-of-4` quorum policy so non-equivocation is enforced peer-to-peer at the protocol layer.
- **Open Scientific Attribution & Versioning:** Semantic protocol versioning, transparent negative-result reporting, shared security contacts, and open academic attribution.

---

## 5. Four-Tier Verification Verdict Standard

Every verification output separates four distinct states so cryptographic integrity is never conflated with regulatory or clinical approval:
1. `INTEGRITY_VALID` — Structural DER/JSON, hash-chain, Merkle inclusion/consistency, and signature checks pass.
2. `TRUST_VALIDATED` — Trust anchors, witness independence, and historical revocation state reported explicitly.
3. `POLICY_SATISFIED` — Protocol/ratchet/rulepack checks against declared reference or partner-approved policy (`mapping ≠ compliance`).
4. `EVIDENCE_INCOMPLETE` — Explicit listing of missing historical CRL/OCSP, unverified external witness independence, or zero clinical clearances.
