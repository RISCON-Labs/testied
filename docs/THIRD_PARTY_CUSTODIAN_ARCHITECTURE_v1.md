# Testied v0.2.0 — Third-Party Blind Intermediate Medical-Record Custody Architecture & Execution Specification

- **Status:** `EXECUTION_READY_SPEC_FOR_NEON_IMPLEMENTATION` (2026-12-22 KST)
- **Baseline Audited:** `Testied v0.1.6.0` (`HEAD = 669cd48`, `Apache-2.0`, Zenodo DOI `10.5281/zenodo.25403851`, `18/18` Z3 invariants, `Remote KMS v1`, `Evidence Lock v1`, `SOTA C11 ZIP-215 Verifier`, `Ed25519 + ML-DSA-65 + SLH-DSA` PQC Hybrid Signer)
- **Target Release:** `Testied v0.2.0` — Dual-Profile `ETSI TS 119 512` (`WithoutStorage` + `WithStorage-Blind`) Zero-Knowledge Intermediate Medical-Record Custodian Engine
- **Target Institutions:** Global Top-Ranked Academic Medical Centers (Newsweek / Statista 2026 Global Top Tier: Mayo Clinic, Toronto General/UHN, Cleveland Clinic, Karolinska, MGH/MGB, Johns Hopkins, Sheba, Charité Berlin, Singapore General Hospital, University Hospital Zurich, AP-HP Paris, NHS St Thomas', University of Tokyo Hospital, Asan Medical Center / SNUH / Samsung Medical Center)

---

## 1. Executive Architectural Diagnosis: Why `v0.1.6.0` Cannot Yet Be Appointed as an Intermediate Record Custodian

`Testied v0.1.6.0` implements an industry-leading **`WithoutStorage` (`WOS`)** non-custodial proof protocol: raw medical records never leave the hospital, and only fixed-size cryptographic digests/roots are signed and anchored. While ideal for zero-custody integrity verification, **a hash-only engine cannot serve as a Third-Party Intermediate Medical-Record Custodian (`제3자 중간 수탁 파트너`)** for four concrete reasons:

1. **No Escrowed Ciphertext Payload (`G-01`):** If a hospital suffers a catastrophic ransomware attack, EHR migration loss, or an insider spoliation dispute (`FRCP 37(e)` / medical malpractice), a 32-byte Merkle root cannot reconstruct or produce the frozen clinical record.
2. **No Post-Quantum Confidentiality / Threshold Key Escrow (`G-02`):** `v0.1.6.0` provides post-quantum *signatures* (`ML-DSA-65` / `SLH-DSA`), which prevent forgery, but provides **zero post-quantum payload encryption (`ML-KEM-768`)** against "Harvest-Now, Decrypt-Later" (HNDL) attacks over 30–100 year statutory retention periods (`Minn. R. 4642.1000` permanent records, pediatric/obstetric 20–30 year retention, Singapore `HCSA` lifetime + 6 years) and **zero `k-of-n` threshold key splitting** to prevent unilateral decryption or vendor lockout.
3. **No Standardized Preservation Vault Protocol (`ETSI TS 119 512`) or Mandatory Read-Access (`열람`) Audit Gate (`G-03`):** Top global hospitals require standardized deposit/verify/retrieve/renew/hold/shred operations (`ETSI TS 119 511 / 119 512`), immutable WORM compliance locks, `<72-hour` disaster recovery manifests (2025/2026 HIPAA Security Rule NPRM), and fail-closed logging of **every record read/retrieval** (enforced since **2026-12-10** under South Korea's revised Medical Service Act Art. 23 & MOHW External EMR Storage Notice, as well as US `ASTM E2147`).
4. **Incomplete Clinical Record Containerization, Sovereign Residency Pinning & Legal Role Allocation (`G-04`–`G-07`):**
   - `tools/fhir_r4_adapter.py` currently covers only 3 FHIR metadata types (`AuditEvent`, `Provenance`, `Consent`), lacking full `45 CFR §170.315(b)(10)` EHI Bulk FHIR `$export`, `HL7 CDA R2`, `DICOM Part 10 / high-frequency waveforms`, and segregated `42 CFR Part 2` (Feb 16, 2026 compliance) containers.
   - Single-zone cloud metadata cannot satisfy **France HDS v2.0/v2.1** (EEA-exclusive physical residency + extraterritorial cloud-act disclosure mandatory since May 16, 2026), **Korea MOHW Art. 23 External Storage Notice**, or **US HIPAA**.
   - Under **US HHS OCR Cloud Computing Guidance**, a persistent custodian of encrypted ePHI — **even WITHOUT the decryption key ("no-view" service)** — is legally a **HIPAA Business Associate** (the conduit exception applies only to transient transmission). Refusing a No-View BAA legally blocks US top hospitals (`45 CFR §164.502(e)`) from depositing encrypted envelopes.
   - `tools/tlog_witness_protocol.py` remains in single-operator simulation rather than deployable multi-institution witness nodes.

---

## 2. Core Solution: Zero-Knowledge Blind Cryptographic Intermediate Custody (`WST-BLIND`)

Testied resolves the custody contradiction without ever becoming a wet-lab plaintext PHI warehouse by introducing **Tier-2 `WithStorage-Blind` (`WST-BLIND`)** alongside **Tier-1 `WithoutStorage` (`WOS`)**:

- **Zero Plaintext / Zero Unilateral Decryption (`No-View` Mathematically Enforced):** All clinical payloads are encrypted *inside the hospital boundary* using streaming chunked `AES-256-GCM` (`4 MiB` chunks) under a per-envelope 256-bit DEK encapsulated via **Post-Quantum Hybrid KEM (`X25519 + ML-KEM-768`, NIST FIPS 203, verified on local `OpenSSL 4.1.0`)** and split across a **`2-of-3` Verifiable Shamir Threshold Policy**:
  - `Share 1`: Hospital Primary HSM
  - `Share 2`: Hospital Disaster-Recovery HSM (`Share 1 + Share 2` enables immediate `<72h` hospital self-restoration with **zero dependency on Testied**)
  - `Share 3`: Independent Fiduciary / Court / Ethics / Patient-Designated Escrow Key (`Share 1 + Share 3` or `Share 2 + Share 3` enables dispute production or HSM-loss recovery)
  - **Testied Key Possession = `0` shares** (cannot decrypt even under breach or compulsion; qualifies encrypted blobs for **HHS OCR HIPAA Breach Notification Safe Harbor** under NIST SP 800-111 / FIPS 140-3).
- **Ciphertext-Level Multi-Decade Preservation:** Testied seals the outer ciphertext + non-PHI preservation header with `Ed25519 + ML-DSA-65 + SLH-DSA`, logs monotonic chain extensions in `Remote KMS`, enforces WORM compliance retention + `FRCP 37(e)` multi-party legal holds, logs every `RetrievePO` access event fail-closed *before* releasing ciphertext bytes, and performs periodic **RFC 4998 §5.2 Timestamp & SHA-384/SHA-512 Hash-Tree Renewals over ciphertext** without decryption.
- **Peer-to-Peer Co-Custody Legal Symmetry:** Paired with a standardized **No-View Cryptographic Co-Custody Addendum** (allocating ciphertext immutability, WORM lock, 72h availability, and RFC 4998 renewal to Testied, while allocating 100% of decryption key custody, clinical accuracy, IRB/consent, and `45 CFR §§164.524/526` patient-access/amendment workflows to the partner hospital).

---

## 3. Global Top-Hospital Regulatory & Sovereignty Requirements Matrix (Verified 2026-12-22)

| Jurisdiction & Representative Top Hospitals | Governing Custody Laws & Standards (2026) | Mandatory Technical & Legal Controls Mapped in `v0.2.0` |
|---|---|---|
| **United States** (Mayo Clinic, Cleveland Clinic, MGH/MGB, Johns Hopkins) | HIPAA Security Rule (`45 CFR §164.312` + 2025/2026 NPRM `90 FR 898`), HHS OCR Cloud Computing "No-View" Guidance, `42 CFR Part 2` (Feb 16, 2026), ONC `45 CFR §170.315(b)(10)` EHI Export, `FRE 902(13)/(14)`, `FRCP 37(e)`, `Minn. R. 4642.1000` (7 permanent elements) | Standardized **No-View BAA Addendum** + NIST SP 800-111 / FIPS 140-3 `AES-256-GCM` + `X25519+ML-KEM-768` Safe-Harbor encryption; `<72h` DR restore manifest & drill receipt; dynamic asset inventory; segregated `42 CFR Part 2` envelope domain; permanent-record destruction hard-block (`INV-01`). |
| **European Union** (Charité Berlin, Karolinska, AP-HP Paris) | GDPR Art. 28/32 + EDPB 01/2020 HYOK Supplementary Measures, **eIDAS 2.0 (`Reg. 2024/1183`) Qualified Electronic Archiving**, **ETSI TS 119 511 & TS 119 512**, **EHDS (`Reg. 2025/327`)**, **France HDS v2.0/v2.1** (mandatory since May 16, 2026; EEA-only physical hosting + non-EU extraterritorial law disclosure) | Native `ETSI TS 119 512` `PreservationProfile` (`WOS`, `WTS`, `WST-BLIND`); EEA-pinned sovereign storage profile (`EU-EEA-EIDAS2-HDS-V2`) blocking non-EEA storage endpoints (`INV-23`) with explicit extraterritorial cloud-act metadata; `RFC 4998 §5.2` ciphertext renewal. |
| **South Korea** (Asan Medical Center, SNUH, Samsung Medical Center) | **의료법 제23조 제2항** 및 보건복지부 고시 **「전자의무기록의 관리·보존에 필요한 시설과 장비에 관한 기준」** 외부보관 요건, **2026-12-10 시행 개정 의료법(`기재·추가기재·수정` + `열람` 접속기록 전수 보관 및 의무기록 보존기간 일치)**, 개인정보보호법 | Domestic residency profile (`KR-MOHW-ART23-2026`); redundant WORM backup & DR manifest; **fail-closed `RetrievePO` read-audit logging (`INV-22`)** retaining immutable `열람` logs for the full retention life of the underlying medical record. |
| **Canada** (Toronto General – UHN) | Ontario `PHIPA` (`Personal Health Information Protection Act` — Health Information Network Provider `HINP` / Electronic Service Provider rules) | Canadian sovereign residency zone (`CA-ON-PHIPA`), zero-view ciphertext custody, complete audit trail of every electronic retrieval and disclosure. |
| **United Kingdom & Switzerland** (NHS St Thomas', Zurich USZ) | UK GDPR, NHS `DSPT`, `DCB0129` (producer) vs `DCB0160` (deployer); Swiss `FADP` / `EPDG` | Explicit `DCB0129` non-CDS archival hazard log + `UK-NHS-DSPT` / `CH-FADP` sovereign residency profiles. |
| **Japan & Singapore** (UTokyo Hospital, Singapore General Hospital) | Japan **3省2ガイドライン** (의료정보 수탁사업자 안전관리) & `ISMAP`; Singapore **HCSA** (lifetime + 6yr retention) & `PDPA` | `JP-3M2G-ISMAP` & `SG-HCSA-PDPA` residency/retention profiles supporting 100-year multi-generation `RFC 4998 §5.2` hash-tree upgrades. |

---

## 4. Exact Wire & Data Contracts to Implement in `v0.2.0`

### 4.1 `testied-custody-envelope/v1` (Zero-Knowledge Blind Preservation Object)

```json
{
  "schema": "testied-custody-envelope/v1",
  "po_id": "PO-20261222-<32hex>",
  "storage_model": "WST-BLIND",
  "tenant_id": "partner-amc-001",
  "jurisdiction_profile": "US-HIPAA-NO-VIEW",
  "storage_zone": "us-sovereign-east",
  "record_class": "FHIR_R4_EHI_BULK_EXPORT | HL7_CDA_R2 | DICOM_WAVEFORM_CHUNKED | EMR_READ_WRITE_ACCESS_LOG | PART2_SEGREGATED_SUD",
  "part2_segregated": false,
  "contains_plaintext_phi": false,
  "custodian_holds_decryption_key": false,
  "encryption": {
    "aead_algorithm": "AES-256-GCM-CHUNKED-4MIB",
    "chunk_size_bytes": 4194304,
    "chunk_count": 1,
    "chunk_merkle_root_sha384": "<96hex>",
    "ciphertext_total_bytes": 18432,
    "ciphertext_sha384": "<96hex>",
    "kem_suite": "X25519-ML-KEM-768-HKDF-SHA384-V1",
    "recipient_x25519_spki_sha384": "<96hex>",
    "recipient_mlkem768_spki_sha384": "<96hex>",
    "x25519_ephemeral_pub_b64": "<base64>",
    "mlkem768_ciphertext_b64": "<base64>",
    "wrapped_dek_aes256gcm_b64": "<base64>",
    "threshold_policy": {
      "scheme": "SHAMIR-GF256-VERIFIABLE-V1",
      "threshold_k": 2,
      "total_shares_n": 3,
      "custodian_held_shares": 0,
      "share_holders": [
        {"share_index": 1, "holder_role": "HOSPITAL_PRIMARY_HSM", "share_commitment_sha384": "<96hex>"},
        {"share_index": 2, "holder_role": "HOSPITAL_DR_HSM", "share_commitment_sha384": "<96hex>"},
        {"share_index": 3, "holder_role": "INDEPENDENT_FIDUCIARY_ESCROW", "share_commitment_sha384": "<96hex>"}
      ]
    }
  },
  "retention_and_hold": {
    "worm_lock_mode": "COMPLIANCE",
    "deposited_at_utc": "2026-12-22T06:00:00Z",
    "retention_until_utc": "2056-12-22T06:00:00Z",
    "permanent_record": false,
    "active_holds": []
  },
  "outer_authenticity": {
    "envelope_header_sha384": "<96hex>",
    "pqc_hybrid_signature": {"schema": "testied-pqc-hybrid-signature/v1", "...": "..."},
    "remote_kms_receipt": {"schema": "testied-remote-kms-receipt/v1", "...": "..."}
  }
}
```

### 4.2 `ETSI TS 119 512` Preservation Vault Operations (`tools/custody_vault_ts119512.py`)

| Operation | Input | Fail-Closed Preconditions | Output & Side Effects |
|---|---|---|---|
| `GetPreservationProfile` | `profile_id` | Valid registered profile (`WOS`, `WTS`, `WST-BLIND`) | Machine-readable `ETSI TS 119 512` profile JSON declaring storage model, algorithms, and SLA. |
| `PreservePO` | `envelope`, `ciphertext_stream` | `contains_plaintext_phi == false`; `custodian_holds_decryption_key == false`; `custodian_held_shares < threshold_k`; `storage_zone` permitted by `jurisdiction_profile`; chunk AEAD tags & `chunk_merkle_root_sha384` match; `Part 2` segregated key check; PQC signature valid | Writes ciphertext + immutable WORM metadata to crash-safe vault store; signs monotonic receipt via `Remote KMS`; returns `PreservationReceipt`. |
| `VerifyPO` | `po_id` | `po_id` exists (or tombstone exists) | Recomputes ciphertext SHA-384, chunk Merkle root, PQC hybrid signature, Remote KMS chain inclusion, WORM lock & ERS renewal health **with zero decryption**; emits 4-tier verdict. |
| `RetrievePO` | `po_id`, `access_request` (`requester_id`, `role`, `purpose`, `legal_basis`, `auth_sig`) | Valid requester signature; **MUST first commit & sign `CUSTODY_READ_AUDIT` record** into WAL access-audit chain (`INV-22`); if audit write fails, `0` bytes released | Returns `(ciphertext_stream, envelope, signed_read_audit_receipt)`. |
| `RenewPO` | `po_id`, `renewal_mode` (`TIMESTAMP_ONLY` \| `CIPHERTEXT_HASHTREE_UPGRADE`) | `VerifyPO` passes prior to renewal | Wraps prior evidence + ciphertext SHA-384/SHA-512 into new `RFC 4998 §5.2` `ArchiveTimeStamp` (+ optional `SLH-DSA-SHA2-128s` archival signature). |
| `HoldPO` | `po_id`, `hold_action` (`PLACE` \| `RELEASE`), `hold_id`, `authority_sig` | Authenticated partner legal/HIM authority | Appends immutable hold event; `active_holds` set updated; blocks `DeletePO` while non-empty (`INV-20`). |
| `DeletePO` | `po_id`, `destruction_auth` | `now >= retention_until_utc`; `active_holds == []`; all 7 `INV-01` `evaluate_destruction_gate` flags satisfied; valid partner destruction signature | Zeroizes KEM/wrapped-DEK material & ciphertext replicas (**Verifiable Crypto-Shredding**, `INV-24`), appends signed `DESTRUCTION_TOMBSTONE` to transparency log. |
| `ExportDRManifest` | `tenant_id` | Authenticated tenant | Emits deterministic `<72h` disaster-recovery inventory, SHA-384 pins, and parallel bulk-restore plan (`HIPAA NPRM 72h standard`). |

### 4.3 Six New Z3 Formal Safety Invariants (`INV-19`..`INV-24` -> Total `24/24`)

1. **`INV-19` (Zero-Knowledge Custodian Blindness):** Given Shamir threshold $k \ge 2$ and custodian-held share count $s_c < k$ (default $s_c = 0$) with uncompromised hybrid KEM (`X25519 + ML-KEM-768`, at least one hard), the custodian cannot derive `DEK` (`UNSAT` + mutated $s_c = k$ `SAT` counterexample).
2. **`INV-20` (WORM Compliance Lock × Multi-Party FRCP 37(e) Hold Immutability):** For any preservation object, `(now < retention_until ∨ active_hold_count > 0 ∨ permanent_record) => ¬(delete_permitted ∨ overwrite_permitted)`.
3. **`INV-21` (Threshold Liveness & Anti-Lockout 72-Hour Self-Restore):** Under `2-of-3` share allocation `(Hospital_Primary, Hospital_DR, Fiduciary)`, hospital self-restores (`|H| = 2 >= k`) even when `Testied_Online == false` and `Fiduciary_Online == false`; AND recovers under single HSM loss (`1 Hospital + 1 Fiduciary == 2 >= k`); while any single leaked share (`1 < k`) fails decryption.
4. **`INV-22` (Mandatory Pre-Release Read-Audit Completeness — KR 2026-12-10 `열람` Mandate & ASTM E2147):** `ciphertext_bytes_released => (read_audit_committed ∧ read_audit_signed ∧ read_audit_retention_until >= record_retention_until)`.
5. **`INV-23` (Sovereign Residency & Extraterritorial Isolation Gate — France HDS v2.0 / GDPR / KR Art. 23):** `preserve_admitted => (target_zone ∈ profile.allowed_zones ∧ (profile.forbid_extraterritorial_control => ¬target_zone_extraterritorial_exposed))`.
6. **`INV-24` (Part-2 Segregation & Post-Retention Verifiable Crypto-Shredding):** `is_42cfr_part2 => (dedicated_part2_key_domain ∧ redisclosure_notice_bound)`, and `crypto_shred_complete => (all_replicas_kem_zeroized ∧ tombstone_logged ∧ prior_merkle_chain_intact)`.

---

## 5. File-by-File Implementation Blueprint for Gemini Neon (`Phase 1` → `Phase 6`)

When executing the implementation phases in the `testied` repository root:

### Phase 1: Post-Quantum Blind Envelope Crypto & Shamir `k-of-n` Threshold Engine
- **Create `tools/blind_custody_crypto.py`:**
  - Native `OpenSSL 4.1.0` `X25519` + `ML-KEM-768` (`genpkey`, `pkeyutl -encap/-decap`) hybrid KEM with `HKDF-SHA384` domain-separated combiner binding both SPKI SHA-384 fingerprints.
  - Streaming chunked `AES-256-GCM` (`4 MiB` default chunk size, `chunk_index` + `is_final` + `po_id` in GCM AAD, streaming chunk SHA-384 Merkle root).
  - Pure-Python constant-time-table `GF(256)` Shamir Secret Sharing (`split_secret(secret_32b, k, n)` / `recover_secret(shares, k)`) with per-share SHA-384 commitments (`custodian_held_shares == 0` enforced by default).
- **Create `tests/test_blind_custody_crypto.py`:**
  - Roundtrip `X25519 + ML-KEM-768` + multi-chunk `AES-256-GCM`; chunk reorder/truncation/1-bit flip rejection; `2-of-3` combinations `(1,2)`, `(1,3)`, `(2,3)` recovery; `1-of-3` information-theoretic non-recovery; wrong SPKI transcript binding rejection.

### Phase 2: Universal Clinical Record Packer & Sovereign Residency Profiles
- **Create `tools/sovereign_residency_profiles.py` & `rules/custody/residency_profiles.json`:**
  - Profiles for `US-HIPAA-NO-VIEW`, `EU-EEA-EIDAS2-HDS-V2`, `KR-MOHW-ART23-2026`, `CA-ON-PHIPA`, `UK-NHS-DSPT`, `JP-3M2G-ISMAP`, `SG-HCSA-PDPA` with allowed zones, extraterritoriality flags, WORM requirements, and statutory retention floors.
- **Create `tools/clinical_envelope_packer.py`:**
  - Deterministic containerization + blind encryption for all 5 clinical classes: (1) ONC `§170.315(b)(10)` FHIR R4 Bulk `$export` NDJSON, (2) HL7 CDA R2 / PDF/A-3 clinical documents, (3) chunked DICOM Part 10 / CTG / ECG / EEG waveforms, (4) `ASTM E2147` + Korea 2026-12-10 `열람·기재·수정` EMR access logs, and (5) segregated `42 CFR Part 2` SUD consent envelopes (blocking unsegregated Part 2 commingling).
- **Create `tests/test_clinical_envelope_packer.py`:**
  - 100% synthetic fixtures covering all 5 record classes, cross-zone residency violation rejection (e.g., `EU-EEA-EIDAS2-HDS-V2` envelope rejected on `us-east` target), and unsegregated `42 CFR Part 2` fail-closed block.

### Phase 3: `ETSI TS 119 512` Blind Custody Vault, Mandatory Read-Audit & Deployable Multi-Org Witness
- **Create `tools/custody_vault_ts119512.py`:**
  - Crash-safe SQLite WAL + filesystem WORM blob store implementing `GetPreservationProfile`, `PreservePO`, `VerifyPO`, `RetrievePO` (fail-closed pre-release `CUSTODY_READ_AUDIT` logging with retention >= record retention), `RenewPO` (ciphertext `RFC 4998 §5.2` + `SLH-DSA` renewal), `HoldPO`, `DeletePO` (7-guard `INV-01` + WORM expiry + verifiable crypto-shredding tombstone), and `ExportDRManifest` (`<72h` restore drill).
- **Create `tools/witness_node_server.py`:**
  - Standalone C2SP `tlog-witness` HTTP server (`POST /add-checkpoint`, `GET /healthz`, SQLite WAL state) + multi-institution deployment config template so partner hospitals can run independent witness slots immediately.
- **Create `tests/test_custody_vault_ts119512.py`:**
  - Full lifecycle tests: deposit, zero-knowledge verify, fail-closed read-audit gate (simulated audit failure releases `0` bytes), multi-hold block on deletion, WORM unexpired block, post-expiry 7-guard crypto-shredding, `<72h` DR restore drill verification, and 3-institution loopback HTTP witness quorum test.

### Phase 4: Z3 Formal Proof Expansion (`18/18` → `24/24`)
- **Update `tools/verify_invariants_z3.py` & `tests/test_option2c_protocols.py`:**
  - Add `INV-19..24` with both `UNSAT` safety proofs and `SAT` mutated-guard non-vacuity checks; regenerate `data/formal/z3-invariants-receipt.json` (`proved_count: 24`).

### Phase 5: CISO Procurement & Legal Co-Custody Dossier Generator
- **Create `docs/NO_VIEW_CO_CUSTODY_ADDENDUM_v1.md`:**
  - Non-subordinate Peer-to-Peer Co-Custody Legal/Technical Addendum Template (`LEGAL_COUNSEL_REVIEW_TEMPLATE_NOT_LEGAL_ADVICE`) covering US HIPAA No-View BA role split + Breach Safe Harbor, EU GDPR Art. 28/32 HYOK + eIDAS 2.0 / France HDS v2.0, and Korea Medical Service Act Art. 23 (2026-12-10 revision).
- **Create `tools/build_ciso_procurement_pack.py`:**
  - Generates `data/procurement/ciso-custody-readiness-v0.2.0.json` mapping every executable module, test, and Z3 invariant (`INV-01..24`) to HIPAA 2025/2026 NPRM, HECVAT v4, ISO 27001:2022 / ISO 27799, ETSI TS 119 511/512, France HDS v2.0 Activity 6, and Korea MOHW Art. 23 external EMR notice, while **honestly listing external third-party certifications not yet held (`SOC 2 Type II`, `ISO 27001 cert`, `HDS cert`, `QTSP status` = `NOT_YET_CERTIFIED`)**.

### Phase 6: Public Surface `v0.2.0` Sync, Independent Exit Bundle `v0.2.0`, Full Gates & Sillok Seal
- Update `public/verify/testied_verify.py` (`--custody-envelope` zero-knowledge offline verification mode), `/verifier/`, `/partner-charter/` (Two-Tier Mode Switch: `Tier 1 WithoutStorage 0-BAA` vs `Tier 2 WithStorage-Blind Co-Custody`), EN/KO + 5 i18n locales, KO font subset, `VERSION` (`0.2.0.0`), and `data/exit-bundle-v0.2.0.0`.
- Pass 100% of `node tools/check_site.mjs`, `node --test tests/`, Python `unittest` suites, C11 SOTA verifier regression, `live_copy_audit.sh`, `run_fdb_audit.sh` (`FDB >= 85`, `Slop <= 20`, `0` overflow), public anti-leak scan (`0` leaks), deploy to Cloudflare (only if approved by Founder), push Git, and seal Sillok `REPORT`.
