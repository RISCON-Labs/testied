# Testied v0.3.0.0 — Section 4 Last-Mile Custody, C2SP Witness Federation, SMART Bulk FHIR/HSM & Bitcoin PoW Anchor Specification

- **Status:** `LOCKED_EXECUTION_READY_SPEC_FOR_NEON_IMPLEMENTATION` (2026-12-23 KST)
- **Baseline Audited:** `Testied v0.2.0.0` (`HEAD = 37321de`, Sillok `S-20261222-6732` confirmed in Bitcoin Block `#981,148`; Blueprint `S-20261222-6711` confirmed in Bitcoin Block `#981,142`; `24/24` Z3 invariants, `ETSI TS 119 512` `WOS` + `WithStorage-Blind`)
- **Target Release:** `Testied v0.3.0.0` — Closing the 3 Last-Mile Gaps from `v0.2.0.0` Section 4 Within the Pure Dry-Lab Peer-to-Peer Co-Custody Boundary

---

## 1. Locked Strategic & Architectural Decisions on Section 4 (`4-A`, `4-B`, `4-C`)

### Decision 4-A: External Certifications (`SOC 2` / `ISO 27001` / `HDS v2.0` / `QTSP`) & Hospital `EHR` / `HSM` Integration
- **Rejected Option A-1 (Wet-Lab Direct Hosting & Paid CPA/AFNOR Certification):** Violates the Dry-Lab / Peer-to-Peer Co-Custody boundary by turning RISCON into a subordinate hosted-storage vendor carrying recurring multi-jurisdiction hosting audits.
- **Rejected Option A-2 (Static `NOT_YET_CERTIFIED` Notice Only):** Leaves high integration friction for hospital CISOs, HSM operators, and Epic/Oracle Health FHIR engineers.
- **Locked Option A-3 (`Partner-BYOS Sovereign WORM` + `NIST OSCAL v1.1.3` Automated Evidence + `SMART Backend Services $export` & `RFC 5649 HSM Envelope` Connectors):**
  1. **Partner-BYOS Sovereign WORM Storage Backend (`tools/partner_byos_worm.py`):** Pluggable storage driver abstracting `S3 Object Lock (COMPLIANCE mode)` / `Azure Immutable Blob` / `POSIX WORM` targets owned and already certified (`HDS v2.0`, `HIPAA BAA`, `ISO 27001`, `KR Art. 23 domestic facility`) by the partner hospital, eliminating third-party hosting-certificate blockers on Day 1 while preserving honest `NOT_YET_CERTIFIED` disclosure for RISCON itself.
  2. **Machine-Verifiable `NIST OSCAL v1.1.3` Continuous Assurance Generator (`tools/build_oscal_assurance_bundle.py`):** Emits valid `OSCAL v1.1.3` `component-definition` and `assessment-results` JSON binding live module SHA-256 digests, unit-test verdicts, and Z3 `INV-01..28` formal proofs to `SOC 2 TSC`, `ISO/IEC 27001:2022 + 27799`, `HIPAA 2026 NPRM`, `France HDS v2.0`, and `Korea MOHW Art. 23 (2026-12-10)` controls for zero-touch GRC ingestion.
  3. **HL7 `SMART Backend Services` + `FHIR Bulk Data Access v2.0` Zero-Disk-Plaintext Connector (`tools/smart_fhir_bulk_connector.py`):** Implements `.well-known/smart-configuration` discovery, asymmetric `ES384` `private_key_jwt` (`RFC 7523`, single-use `jti`, `exp - iat <= 300s`, `client_credentials` `system/*.read`), async `$export` (`202 Accepted` polling + authenticated NDJSON stream download), piping chunks directly in memory into `clinical_envelope_packer.py` -> `PreservePO` with `0` plaintext bytes written to disk.
  4. **Standard HSM Key-Wrapping Provider (`tools/hsm_share_provider.py`):** Wraps/unwraps Shamir `2-of-3` shares (`Share 1` Primary HSM, `Share 2` DR HSM, `Share 3` Fiduciary Escrow) via `RFC 5649 AES-256-KWP` (`PKCS#11 CKM_AES_KEY_WRAP_KWP` / `KMIP v2.1` / Cloud KMS envelope compatible) with a deterministic dry-lab HSM conformance emulator verifying `<72h` hospital self-restore without raw share files on disk.

### Decision 4-B: Multi-Institution `C2SP tlog-witness` Operation & Wire Interoperability
- **Rejected Option B-1 (Unsolicited External `witness-network` PRs / Outreach):** Blocked by `D4 Human-Only Gate` (`emails_sent = 0`, no unsolicited external registry submissions).
- **Rejected Option B-2 (Custom JSON Loopback Daemon Only):** Lacks `RFC 6962` Merkle consistency-proof verification (`old_size -> new_size`) and breaks wire compatibility with standard `C2SP tlog-witness` (`OmniWitness`) deployments.
- **Locked Option B-3 (Full `C2SP tlog-witness` Wire + `RFC 6962` Consistency Proofs + Live Cloudflare D1 Seed Witness + 5-Minute Partner Turnkey Kit):**
  1. **Standard `C2SP tlog-witness` Wire & `RFC 6962` Consistency Engine (`tools/tlog_witness_protocol.py`, `tools/witness_node_server.py`):** Implements `RFC 6962 §2.1.2` `SUBPROOF` Merkle consistency proof generation and verification (`old_size -> new_size`), log `vkey` note-signature verification, standard `POST /add-checkpoint` ASCII request body (`old <size>\n<base64_proof_lines>\n\n<signed_checkpoint>`), HTTP `409 Conflict` with `Content-Type: text/x.tlog.size` (`<persisted_size>\n`), and `c2sp.org/tlog-cosignature` (`cosignature/v1`) response lines (preserving JSON backward compatibility).
  2. **Live Read/Verify Seed Witness Endpoints on Cloudflare Worker + D1 (`worker/api-witness.mjs`, `migrations/0003_witness_seed.sql`):** Exposes `/api/witness/status`, `/api/witness/vkey`, and `/api/witness/latest-checkpoint` on `https://testied.risconlabs.com`, honestly reporting `independent_operator_count: 1` and `quorum_status: SEED_SINGLE_OPERATOR_AWAITING_EXTERNAL_PEERS` until external hospital/academic witnesses join.
  3. **Partner 5-Minute Turnkey Witness Deployment Kit (`deploy/witness/`):** Hardened rootless `Dockerfile`, `docker-compose.witness.yml`, `testied-witness.service` (`systemd`), and `tools/verify_witness_federation.py` packaged inside `Exit Bundle v0.3.0.0`.

### Decision 4-C: OpenTimestamps (`OTS`) Bitcoin Mainnet Finalization & Air-Gapped `.ots` Proof Verification
- **Factual Confirmation (2026-12-23 Verified):** Both `v0.2.0.0` Sillok anchors have already finalized on Bitcoin mainnet:
  - Blueprint `S-20261222-6711`: **Bitcoin Block `#981,142`** (`006711-4785b2917cb9c940-opentimestamps-20261222T095230Z-btc981142.ots`)
  - Release `S-20261222-6732`: **Bitcoin Block `#981,148`** (`006732-aca48d49f10bbc8f-opentimestamps-20261222T094724Z-btc981148.ots`)
- **Rejected Option C-1 (Report Sillok Bitcoin Confirmation Only):** Leaves Testied's own preservation envelopes and offline CLI dependent solely on X.509 PKI TSAs (`DigiCert + Certum`).
- **Locked Option C-2 (Native Air-Gapped OpenTimestamps v1 + 80-Byte Bitcoin Block-Header PoW Verifier Embedded in Testied):**
  1. **Zero-Dependency OTS v1 + Bitcoin PoW Verifier (`tools/ots_bitcoin_anchor.py`):** Parses binary `.ots` v1 proofs, executes deterministic hash/append/prepend op trees to derive the expected 32-byte Bitcoin block `merkle_root`, and verifies raw 80-byte Bitcoin block headers offline (`SHA256(SHA256(header_80b)) <= compact_bits_target`, matching block hash, height, timestamp, and bytes `36..68` little-endian `merkle_root`).
  2. **Offline CLI & Vault Integration (`public/verify/testied_verify.py --ots` & `custody_vault_ts119512.py`):** Enables air-gapped verification of dual-system time anchors (`RFC 3161 Dual-TSA` + `Bitcoin Mainnet PoW OTS`) using pinned block-header fixtures (`public/data/verification-corpus/bitcoin-anchor-headers.json` & finalized `.ots` proof vector).

---

## 2. Formal Verification Expansion: Z3 Safety Invariants `24/24` → `28/28`

1. **`INV-25` (`RFC 6962` Witness Consistency & Prefix Immutability):** Witness cosignature emission implies `old_size == 0 ∨ (new_size >= old_size ∧ consistency_proof_valid ∧ log_signature_valid)`; historical leaf mutation under tree growth is rejected (`UNSAT` + mutated `SAT`).
2. **`INV-26` (SMART Backend Services Zero-Disk-Plaintext & Asymmetric Auth Gate):** Bulk `$export` ingestion guarantees `disk_plaintext_bytes == 0` and rejects `client_secret`, user-scoped tokens, `exp - iat > 300`, or replayed `jti` (`UNSAT` + mutated `SAT`).
3. **`INV-27` (HSM `RFC 5649` Share-Wrap Confidentiality & Partner-BYOS Claim Honesty):** Shamir shares at rest are always HSM-wrapped (`custodian_can_unwrap == false`), and hosting compliance readiness is asserted only when `riscon_holds_external_cert ∨ partner_byos_certified_worm` (`UNSAT` + mutated `SAT`).
4. **`INV-28` (Dual-System Time-Anchor Survival — X.509 PKI × Bitcoin PoW):** Evidence timestamp integrity holds even if all X.509 TSA certificates expire or are revoked, provided an offline-verified Bitcoin block header satisfies `pow_valid ∧ merkle_root_matches` (`UNSAT` + mutated `SAT`).

---

## 3. Six-Phase Execution Plan for Gemini Neon (`Phase 1` → `Phase 6`)

| Phase | Files Created / Updated | Acceptance Gate |
|---|---|---|
| **Phase 1**<br/>`C2SP tlog-witness` Wire + `RFC 6962` Consistency + Turnkey Kit | `tools/tlog_witness_protocol.py`<br/>`tools/witness_node_server.py`<br/>`deploy/witness/Dockerfile`, `deploy/witness/docker-compose.witness.yml`, `deploy/witness/testied-witness.service`<br/>`tests/test_c2sp_witness_rfc6962.py` | Full `RFC 6962` consistency proofs (`0 -> N -> M`), historical leaf-tamper under tree growth rejected (`409` / `400`), `Content-Type: text/x.tlog.size` on size mismatch, `cosignature/v1` interoperability tests `100% PASS`. |
| **Phase 2**<br/>`SMART Backend Services` Bulk `$export` + `RFC 5649` HSM + `Partner-BYOS` WORM | `tools/smart_fhir_bulk_connector.py`<br/>`tools/hsm_share_provider.py`<br/>`tools/partner_byos_worm.py`<br/>`tests/test_smart_bulk_hsm_byos.py` | End-to-end loopback Mock SMART FHIR server (`ES384` `private_key_jwt`, `$export` `202` -> NDJSON -> zero-disk-plaintext `WST-BLIND` `PreservePO`), `RFC 5649 AES-256-KWP` HSM share wrap/unwrap `<72h` restore drill, and `Partner-BYOS` `COMPLIANCE` WORM lock enforcement `100% PASS`. |
| **Phase 3**<br/>Air-Gapped OpenTimestamps Bitcoin PoW Verifier & `NIST OSCAL v1.1.3` | `tools/ots_bitcoin_anchor.py`<br/>`tools/build_oscal_assurance_bundle.py`<br/>`tests/test_ots_and_oscal.py` | Offline verification of real finalized Bitcoin `.ots` proof against pinned 80-byte mainnet block headers (`#981,142` / `#981,148` SHA256d PoW + Merkle root), tamper negative tests, and `OSCAL v1.1.3` (`component-definition` + `assessment-results`) generation `100% PASS`. |
| **Phase 4**<br/>Z3 Formal Proofs (`24/24` → `28/28`) | `tools/verify_invariants_z3.py`<br/>`data/formal/z3-invariants-receipt.json`<br/>`tests/test_option2c_protocols.py` | `INV-01..28` (`proved_count: 28, planned_remaining_count: 0, ok: true`) with both `UNSAT` safety and mutated `SAT` non-vacuity checks. |
| **Phase 5**<br/>Cloudflare D1 Live Seed Witness (`/api/witness/*`) & `v0.3.0.0` Verifier/CLI Sync | `migrations/0003_witness_seed.sql`<br/>`worker/api-witness.mjs`, `worker/index.mjs`, `wrangler.json`<br/>`public/verify/testied_verify.py` (`--ots`)<br/>`public/verifier/`, `public/partner-charter/`, KO font subset, `VERSION` (`0.3.0.0`) | Live Worker + D1 `/api/witness/status` & `/api/witness/vkey` tests (`single-operator seed` honest label), CLI `--ots` & `--custody-envelope` verified, `data/exit-bundle-v0.3.0.0` `REPRODUCE.sh` `100% PASS`. |
| **Phase 6**<br/>Full Quality Gates, Cloudflare Deploy, Git Push & Sillok Seal | `check_site.mjs --self-contained`, `node --test`, Python `unittest`, `live_copy_audit.sh`, `run_fdb_audit.sh` | `0` leaks/overclaims, `FDB >= 95`, `Slop == 0`, live `X-Testied-Version: 0.3.0.0` SHA-256 byte match, D1 migration applied, Git push to `origin/main`, Sillok `REPORT` receipt sealed (`emails_sent = 0`). |
