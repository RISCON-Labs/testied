# Responsibility Boundary v0 — Draft for Founder Review

> **STATUS:** `DRAFT_PRIVATE_FOR_FOUNDER_REVIEW` (DO NOT publish as `/partner-charter/` or issue as a binding legal commitment without explicit Founder sign-off.)
> **Revision Date:** 2026-12-19 (KST)
> **Applies To:** Testied × GALENOS Peer-to-Peer Dry-Lab Co-Protocol

---

## 1. Core Positioning Statement (Candidate Public Summary)

> **Equal partners. Institution-owned data and jurisdiction. Independently verifiable evidence. Zero commercial license billing. No dependency on RISCON-hosted verification.**

This framework describes an engineering and governance **Responsibility Boundary** between a dry-lab verification protocol producer (**RISCON Labs / RISCON Co., Ltd.**) and an independent healthcare or research partner institution. It is not a vendor-client SaaS contract, not a Business Associate Agreement, and not legal advice.

---

## 2. Architectural Zero-PHI Condition (Not a Legal Waiver)

- RISCON Labs does **not** claim a contractual waiver from HIPAA, GDPR, PIPA, APPI, PDPA, or equivalent health-data laws.
- Instead, the Dry-Lab Co-Protocol operates strictly under an **architectural boundary**: RISCON Labs does not create, receive, maintain, or transmit Protected Health Information (PHI) or real patient records.
- For patient-derived institutional tracks (`Track A2`), **partner-keyed HMAC or 256-bit salted commitments remain inside the partner institution's own operational log**; only aggregate cryptographic tree heads (`testied-enclave-tree-head/v1`) and non-patient protocol metadata cross external boundaries.
- Salting or HMAC mitigates dictionary guessing only and does **not** constitute HIPAA 45 CFR §164.514(b) de-identification or GDPR anonymization. Any workflow that would require RISCON Labs to receive or maintain PHI is outside the scope of this Dry-Lab Co-Protocol.

---

## 3. Three-Way Responsibility Matrix

### A. RISCON Labs — Producer-Owned Obligations (Dry-Lab Neutral Core)
| Obligation | Concrete Mechanism & Current Status |
|---|---|
| **Intended-Use Boundary** | Explicit non-medical-device / non-CDS / non-custodial dry-lab cryptographic & formal verification tooling declaration. |
| **Open Verification Specs & Test Vectors** | Public positive and negative verification corpus (`RFC 4998 ERS`, `RFC 6962`, `GALENOS DSI reference exemplar`, `FHIR R4 synthetic fixture`). |
| **Offline Standalone Verification** | Air-gapped browser RAM verifier (`CSP connect-src 'none'`), standalone Python CLI (`testied_verify.py`), and independent 2nd-implementation `asn1crypto` ERS verifier. |
| **Continuity Without RISCON (No "Forever" Bluff)** | Rather than promising indefinite hosted uptime, RISCON delivers an **Independent Exit Bundle** (`MANIFEST.json` + verifiers + archived public TSA roots + `REPRODUCE.sh`) so evidence remains verifiable and renewable even if RISCON or an original TSA disappears. |
| **Producer Software Hygiene** | Versioned releases, reproducible build artifacts, SBOM publication roadmap, Coordinated Vulnerability Disclosure (CVD) channel, honest `Implemented / Not yet built` status table, and manufacturer-side clinical safety boundary notes (e.g., UK DCB0129 producer scope distinguished from DCB0160 deployer scope). |
| **Economic Neutrality Disclosure** | Zero commercial license billing; `0% private dividend` is currently a **founder commitment (legal entrenchment in corporate articles/trust pending Founder execution)**. |

### B. Partner Institution — Institution-Owned Jurisdiction & Clinical Scope
| Obligation | Why It Cannot Be Delegated |
|---|---|
| **Legal Role & Local Regulatory Resolution** | HIPAA Covered Entity, GDPR Controller, EU AI Act Deployer (`Art. 26(6)`), UK NHS Information Governance / `DCB0160`, KR Medical Service Act / PIPA, JP 3M2G / APPI, and SG HCSA / PDPA obligations belong by statute to the operating healthcare institution. |
| **IRB, Ethics & Patient Consent** | Institutional Review Board approval, informed consent, and secondary-use governance remain exclusively with the partner institution. |
| **Enclave Hosting, Security Review & Key Custody** | Local server/enclave operations, hospital HSM/KMS signing key custody, access control, EHR interface development, and internal security review (e.g., HECVAT/DPIA). |
| **Jurisdiction Rulepacks & Hospital Policy Parameters** | Any RISCON-supplied rulepack JSON (e.g., `42 CFR §482.13`, `KR Annex 7`) is labeled `NON_AUTHORITATIVE_REFERENCE`. Partner institutions directly author, review, sign, and own their rulepacks and institutional policy parameters (such as non-violent restraint renewal intervals under `42 CFR §482.13(e)(8)(iii)`). |
| **Wet-Lab, Clinical Deployment & Legal Admissibility** | Clinical decisions, patient care, wet-lab validation, retention/litigation-hold (`FRCP 37(e)`) authorization, and judicial evidentiary certification (`FRE 902(13)/(14)` qualified-person declarations). |

### C. Joint Governance — Peer-to-Peer Co-Protocol
- **Partner-as-Witness (`C2SP tlog-witness`):** Partner institutions can operate independent `tlog-witness` cosigner slots under a `3-of-4` quorum policy so non-equivocation is enforced peer-to-peer at the protocol layer rather than by trusting a single operator.
- **Protocol Evolution & Compatibility:** Semantic versioning of evidence schemas, deprecation notices, and conformance test suites.
- **Joint Scientific Evaluation & Attribution:** Pre-registered dry-lab/synthetic reproduction studies, transparent negative-result reporting, shared incident contact points, and open academic attribution.

---

## 4. Explicit Verification Verdict Tiers (Mandatory Across UI & CLI)

To prevent equating cryptographic hash validation with regulatory or clinical approval, every verification output separates four distinct states:
1. `INTEGRITY_VALID` — Structural ASN.1/JSON, hash-chain, Merkle inclusion/consistency, and signature checks pass.
2. `TRUST_VALIDATED` — Trust anchors, independent witness quorum, and historical revocation state are evaluated separately (e.g., `PARTIAL_HISTORICAL_REVOCATION_UNVERIFIED` or `SINGLE_OPERATOR_SIMULATION_NOT_INDEPENDENT`).
3. `POLICY_SATISFIED` — Protocol/rulepack/ratchet checks against a declared reference template or partner-approved policy (`mapping ≠ compliance`).
4. `EVIDENCE_INCOMPLETE` — Explicit flags for any missing revocation material, unproved invariants, unapproved rulepacks, or absent external witness independence.

---

## 5. Pending Founder Decisions Before Public Release
- [ ] Approve legal/corporate wording for `0% private dividend` entrenchment status.
- [ ] Confirm open-source license selection before making any private repository public.
- [ ] Approve final EN/KO public text before deploying any `/partner-charter/` route.
