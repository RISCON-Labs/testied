# Testied No-View Cryptographic Co-Custody Addendum v1.0 (Legal Counsel Review Template)

> **STATUS:** `LEGAL_COUNSEL_REVIEW_TEMPLATE_NOT_LEGAL_ADVICE` (2026-12-22)
> **Applies Strictly To:** `Tier 2 (ETSI TS 119 512 WithStorage-Blind)` Zero-Knowledge Encrypted Intermediate Medical-Record Custody.
> *(For `Tier 1 WithoutStorage` hash/root-only verification, zero ePHI is created, received, maintained, or transmitted by RISCON and no BAA is triggered.)*

---

## 1. Peer-to-Peer Co-Custody Symmetry (Not Vendor Subordination)

This Addendum establishes a symmetrical **Peer-to-Peer No-View Co-Custody Boundary** between **RISCON Co., Ltd. (Testied)** ("Blind Cryptographic Custodian") and the participating healthcare institution ("Partner Institution / Covered Entity / Data Controller").

1. **Mathematical Zero-View Guarantee (`INV-19`):** All clinical records deposited under `PreservePO` are encrypted *inside the Partner Institution's enclave* using NIST SP 800-111 / FIPS 140-3 compliant `AES-256-GCM` wrapped via hybrid post-quantum `X25519 + ML-KEM-768` (NIST FIPS 203) and split under a `2-of-3` Shamir threshold policy. **Testied holds `0` decryption key shares** and is mathematically incapable of viewing, indexing, mining, or disclosing plaintext PHI.
2. **Hospital Anti-Lockout Guarantee (`INV-21`):** The Partner Institution retains `Share 1` (Primary HSM) and `Share 2` (DR HSM), guaranteeing independent `<72-hour` disaster recovery without Testied participation.

---

## 2. Jurisdiction-Specific Role Allocation Schedules

### Schedule A — United States (HHS OCR HIPAA "No-View" Business Associate Role & Breach Safe Harbor)
- Per **HHS OCR HIPAA & Cloud Computing Guidance**, persistent storage of encrypted ePHI without decryption keys constitutes a **"No-View" Business Associate** relationship (the conduit exception does not apply to persistent storage).
- **Flexible & Scalable Safeguard Allocation:**
  - **Testied Attests To:** Ciphertext physical/storage integrity (`VerifyPO`), WORM `COMPLIANCE` retention lock (`INV-20`), fail-closed `RetrievePO` access-audit logging (`INV-22`), `<72-hour` DR restoration manifest availability (`ExportDRManifest`), and periodic `RFC 4998 §5.2` ciphertext renewal (`RenewPO`).
  - **Partner Institution Exclusively Owns:** Decryption key custody (`HYOK`), clinical user authentication, patient access & amendment fulfillment (`45 CFR §§164.524, 164.526`), accounting of clinical disclosures, `42 CFR Part 2` (Feb 16, 2026) segregated consent administration (`INV-24`), and `FRCP 37(e)` legal-hold / destruction authorization (`INV-01`).
  - **Breach Notification Safe Harbor:** Because Testied holds `0` decryption keys and stores only NIST SP 800-111 compliant `AES-256-GCM` ciphertext, unauthorized access to ciphertext blobs without compromise of Partner HSM keys qualifies for the HHS OCR encryption safe harbor (`45 CFR §164.402`).

### Schedule B — European Union & France (GDPR Art. 28/32 HYOK, eIDAS 2.0, France HDS v2.0)
- Partner Institution remains sole **Data Controller**; HYOK encryption prior to transmission satisfies **EDPB Recommendation 01/2020** supplementary technical measures.
- Under profile `EU-EEA-EIDAS2-HDS-V2`, `INV-23` enforces physical storage strictly inside **EEA sovereign zones** (Partner-BYOS HDS v2.0 certified bucket or equivalent) with explicit extraterritorial cloud-act exposure blocking.
- Long-term preservation API follows **ETSI TS 119 512** (`WithStorage`) with **RFC 4998 §5.2** renewal (Partner selects accredited QTSP timestamping authority where EU Qualified Archiving legal presumption is required).

### Schedule C — South Korea (의료법 제23조 제2항 외부보관 고시 및 2026-12-10 개정 열람 접속기록)
- Under profile `KR-MOHW-ART23-2026`, encrypted backups are pinned to **domestic sovereign WORM zones** (`kr-domestic-seoul-primary` / `kr-domestic-busan-dr` / `kr-partner-onprem`) with `>=2` geo-replicas.
- Every `RetrievePO` call enforces **`INV-22` Fail-Closed Pre-Release Read-Audit Logging**, preserving signed `열람` (view/read) access records for a retention duration `>=` the underlying medical record's statutory retention period, aligned with the **2026-12-10** revised Medical Service Act enforcement.

---

## 3. Explicit Non-Certification Disclosure
Executing this template requires review and signature by each party's qualified legal counsel. Testied's open-source protocol software (`Apache-2.0`) does not constitute an independent third-party `SOC 2 Type II`, `ISO/IEC 27001`, `HDS v2.0`, or `QTSP` certificate; partner hospitals may pair Testied with their own certified sovereign WORM storage targets (Partner-BYOS).
