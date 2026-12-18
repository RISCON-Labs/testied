# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Stack

Static HTML, CSS and JavaScript in `public/`, served as Cloudflare Workers static assets (`wrangler.json`, custom domain `testied.risconlabs.com`, same pattern as other RISCON Labs sites). No build step. Confirmed by 대표님 2026-11-09.

## Users

Primary: hospital directors of quality and patient safety, and hospital legal counsel. They are deciding whether the hospital's records of falls, physical restraints and deliveries would hold up when a family sues or an insurer or NHIS auditor asks, and whether a tool can make those records provably unaltered without adding work for nurses. (Confirmed 2026-11-09.)

Secondary: heads of obstetrics and delivery rooms (records of CTG monitoring, response times and consent), care-hospital operators preparing for the 2027 Korean caregiving-benefit pilot, and reviewers of SIMUL.

## Product Purpose

Testied seals what happened around a hospital care event, in order, so that anyone can later check that the record was not changed: third-party sensor events as the vendor sent them, staff arrival and actions, physical-restraint orders, observations and release, and guardian notifications. Success: a hospital can hand a court, insurer or auditor a dossier that verifies independently, and the honest record protects the clinicians who did their job.

## Positioning

Fall-detection vendors sense and alert; perinatal systems archive. Testied makes no sensors and interprets nothing. It is the evidence layer: every record is hash-chained, signed with a key kept outside the ledger, time-stamped by an independent RFC 3161 authority, and checkpointed to outside parties, so even someone holding the signing key cannot quietly rewrite history once a checkpoint has left the building. The record is neutral; it also shows gaps, which is why courts can trust it.

## Operating Context

- Inputs: webhooks from existing bed-exit radar, camera and mat products; nurse-call and badge events; EMR entries; consent documents (hashed).
- Korean legal frame: 의료법 제36조 제12호, 시행규칙 제39조의7 and 별표 7 (physical restraints); 의료법 제22조·제23조 (records, e-signature); 개정 의료분쟁조정법 effective 2027-05-27 (prosecution limit for high-risk essential care requires proof of monitoring and informed consent); 2027 caregiving-benefit pilot for care hospitals.
- Outputs: incident dossiers, signed checkpoints, a command-line verifier, and the in-browser verifier on this site.
- North-star target (not achieved): serving the world's largest hospitals. Path: Korean obstetric and care hospitals first, then a ward-level pilot in a top Korean hospital, then large US hospitals.

## Capabilities and Constraints

Implemented and tested (code in `/Volumes/Dionyas/RE/worldlabs_bci_rea/prod_engine/`):
- SHA-256 chain, Ed25519 signing with a passphrase-encrypted key that must live outside the ledger folder; verification trusts only caller-supplied public keys.
- RFC 3161 requests sent to a real TSA, tokens stored and checked (imprint, nonce, CMS signature and chain via OpenSSL); late stamps reported.
- Signed, time-stamped checkpoints; concurrent-writer safety; TSA-outage recovery.
- Restraint records follow 별표 7; missing statutory items are sealed as gaps, never filled with defaults.

Constraints:
- Not a medical device by design: no sensor interpretation, no clinical alerts, no treatment claims. Do not imply diagnostic or predictive capability.
- Regulatory status has not been confirmed by MFDS; say "designed as record-sealing software", never "certified" or "exempt".
- Known limit: a key holder who rewrites within the stamp-lag window (default 5 minutes) and before any checkpoint leaves the building leaves no trace.
- Not yet built: batch (Merkle) stamping for very large hospitals, US/China rule packs, SOC 2 / ISMS-P certification, EMR integrations.

## Brand Commitments

- Name: Testied (testify + tied; testi + ed), chosen by 대표님 on 2026-11-09 after the first name, Tallyward, was found in use (tallyward.com). Edition 22 of SIMUL (simul.risconlabs.com). The site must say it is a fully orchestrated company built by simul.risconlabs.com and must not pretend to be a conventional company.
- English is the primary language; a Korean page at `/ko/`.
- No "world's best" claims. Keep measured facts and targets visibly separate.
- No real hospital, company or person names in examples; synthetic data only.

## Evidence on Hand

- 27 automated integrity tests, all passing on 2026-11-09 (`prod_engine/tests/`: sealing core 21, delivery module 6), including insider re-signing, stolen-key late re-stamping, rewrite after checkpoint, tail and middle deletion, forged checkpoint.
- Three real sample ledgers on the site, sealed with the production code and FreeTSA: the ward incident (4 records), the same incident rewritten afterwards by the key holder (fails on the outstanding checkpoint and late stamps), and a delivery case (27 records over 33 minutes).
- A standalone command-line verifier (`public/verify/testied_verify.py`, Python + `cryptography` + `openssl`) that reaches the same verdicts as the core on all three samples.
- A live round trip with the public TSA at freetsa.org on 2026-11-09 (token verified against the FreeTSA root).
- Review report: `/Volumes/Dionyas/RE/worldlabs_bci_rea/FEASIBILITY_REVIEW_DOLBOM_AMBIENT_2026-11-09_KO.md`.
- Cost-only compute sponsorship model, decided by 대표님 on 2026-12-09 (replaces the earlier 2026-11-09 commercial list pricing): Testied takes zero private dividend and issues no commercial license billing. Hospitals participate through per-bed (Care Ledger) or per-delivery-room (Delivery Ledger) at-cost compute sponsorship covering only actual AI orchestration cost and actual compute cost. Smaller hospitals (up to 300 beds) substitute a sponsorship request and recommendation letter from a tertiary hospital. An autonomous closed loop runs end to end with zero manual operator intervention (1-human audit only): intake desk (free/disposable webmail rejected, PIPA privacy consent + self-service withdrawal/erasure) -> automated AI reply (zero free-text to LLM, 7-language deterministic policy templates) -> Cloudflare Email Routing DKIM/DMARC `bh=` verification (topmost `mx.cloudflare.net` header only, `l=` rejected, 72h 1-time challenge) & 2-tier institutional domain gate (Tier A pre-verified registry auto-eligible; Tier B unregistered custom domains routed to `PENDING_DOMAIN_VERIFY`) -> immutable PII-free SHA-256 Sillok seal batch (embedding `audit_chain_head` + `last_seq` for external tail-truncation verification) -> atomic `db.batch` strict-FIFO self-staked compute pool allocation (100u single-case cap, 150u 30d per-domain cap, 24h 40% / 7d 60% / 100u safety-floor triple auto-trip circuit breaker) or institutional compute grant request batching (single-owner lease, mandatory >=32-char HMAC signature, hardened CIDR SSRF + no-redirect). Reference cost estimate unit: 1 bed = 1 compute unit (delivery room = 10 units), reference KRW 3,200 AI orchestration + KRW 2,800 compute per unit-month (settled at actual cost, zero commercial markup).
- Key custody (decided 2026-11-10): on Care Ledger and Delivery Ledger the ledger runs on a hospital server and full records never leave the hospital; Testied keeps the signing key in a key management service separate from the ledger, and the ledger sends only record hashes to be signed. Testied never has the records, so it cannot alter them; the hospital has no key, so it cannot re-sign alone; even together they cannot rewrite records covered by a checkpoint already held outside (guardian receipt, insurer). Enterprise may keep the key in the hospital's own HSM/KMS, still apart from the ledger. Status: planned. The demo signs with the public demo key (`FileKeySigner`, `~/.riscon/testied/demo-signing.pem`); `EvidenceChain` accepts any signer with `sign(bytes) -> bytes`, `public_key_hex` and `key_path = None`, and passes it only the 32-byte record or checkpoint digest, so a remote signer fits without changing the core. The site states the service keeps its own log of every hash it signs; that log is what makes a hospital-side re-sign visible.
- Korean time-stamp authority for production: under review (대표님, 2026-11-10). The demo uses FreeTSA; several authorities and long-term re-stamping stay planned.
- Contracting party (from https://risconlabs.com/company): RISCON Co., Ltd. (주식회사 리스콘), Business Registration No. 578-88-03643, CEO Yoon Jeong (Claire) Kang (대표이사 강윤정), Busan, Republic of Korea.
- Live at https://testied.risconlabs.com since 2026-11-09 (Cloudflare Worker `testied`).
- Absent, must not be fabricated: customers, pilots, testimonials, certifications, clinical outcomes.

## Product Principles

1. Record, never interpret: the ledger states what happened and when, not what it means clinically.
2. Never refuse a fact, never invent one: gaps are sealed as gaps.
3. Trust nothing the ledger says about itself: keys, time and checkpoints come from outside it.
4. No extra clicks for nurses: evidence comes from systems already in the room.
5. Measured is measured, target is target.

## Accessibility & Inclusion

WCAG 2.2 AA. Readers include legal and clinical staff reading closely on desktop; the verifier must work by keyboard and announce results to screen readers.
