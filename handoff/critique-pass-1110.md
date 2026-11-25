# Critique pass, 2026-11-10 (before → after)

Scope: `public/index.html` (EN) and `public/ko/index.html` (KO), plus `public/styles/site.css`, `tools/check_site.mjs` and `handoff/law-texts.md`. Nothing was deployed. Sealing core (`prod_engine/`) was read only.

Sources checked for every claim: `evidence_seal.py`, `care_evidence_ledger_service.py`, `obstetric_evidence_service.py`, `public/data/*.json`, `tools/make_sample_ledger.py`, `tools/make_delivery_sample.py`, PRODUCT.md, DESIGN.md, the FreeTSA token of ward record 3 (`openssl ts -reply -text`), law.go.kr Open API (via the k-skill proxy, same route as law-texts.md), and the three press reports cited on the page.

## A1. Hero lede

- EN before: "… with a signing key kept outside your hospital systems and a time stamp from an independent authority. Years later, anyone can verify the record, and nobody can quietly alter it."
- EN after: "Testied seals the medical record of a fall, a restraint or a delivery as each entry is made, the unfavourable entries included. That is why a court can rely on the favourable ones, and why a fetal monitoring gap stands as exactly 6 minutes, not the worst a court might assume. Years later, any change still shows."
- KO before: "… 서명 키는 병원 시스템 밖에 두고 … 누구도 몰래 수정할 수 없습니다."
- KO after: "Testied는 낙상·신체보호대·분만 관련 차트를 발생 즉시, 불리한 기록까지 함께 봉인합니다. 그래서 법정은 유리한 기록도 믿을 수 있고, 태아감시 공백은 최악으로 추정되는 대신 '정확히 6분'으로 확정됩니다. 수년이 지나도 수정하면 드러납니다."
- "6 minutes" is the sealed `OB0_MONITORING_GAP.gap_minutes` (6.0) in `delivery-sample.json`; `check_site.mjs` now checks it.
- "Unchanged since sealing, not that the content is true" lives in the new section (A3, first Q&A).

## A2. Signing-key wording

- Unified to "kept apart from the ledger / 원장과 분리" in: How it works step 2 (EN "held outside the ledger" → "kept apart from the ledger"; KO "원장 밖에 보관한" → "원장과 분리된"), the proof strip, the Enterprise plan ("Signing key in your own HSM or cloud KMS, kept apart from the ledger" / "서명 키를 원장과 분리해 병원 HSM·클라우드 KMS에"), and the new Q&A "Who holds the signing key?".
- The hero's "outside your hospital systems / 병원 시스템 밖" is gone.
- The rule, as the code decides it: `EvidenceChain.__init__` raises `ValueError` when `dirname(realpath(key_path)) == dirname(realpath(db_path))`, i.e. the key file sits in the same folder as the ledger database. HSM/KMS signers have `key_path = None` and are not checked. Page wording: "the ledger will not open if the signing-key file sits in its own folder" / "키 파일이 원장과 같은 폴더에 있으면 원장이 열리지 않습니다".
- Structure explained once (Q&A): checkpoint held outside → even the key holder cannot rewrite covered records (`_verify_checkpoint`); a rewrite more than 5 minutes after entry gets a late stamp (`max_stamp_lag_sec=300`); the first five minutes before a checkpoint are the known open window (PRODUCT.md "Known limit"), closed by sending checkpoints at the incident.
- Base-plan key custody: not stated in PRODUCT.md or on the page. Not invented; left for the owner.

## A3. New section `#proves`

- EN "What a seal proves, and what it doesn't." / KO "봉인이 증명하는 것과 하지 않는 것." Placed after `#status`, before `#pricing`, 8 Q&As in a two-column `.about.faq` grid (new 3-line CSS rule; one column under 900px).
- Q&As: content truth; device errors before sealing (CTG gap record, statutory gaps, real entry time); a second ledger (checkpoints + tokens naming each hash); late notes and corrections (event time + entry time sealed, `backdated_or_delayed_events` reports late entries, append-only, dedicated correction format planned); EMR audit trail (no legal claims); key custody; what sealing sends out (TSA request = hash + nonce, checkpoint = signed head hash); time-stamp authority (FreeTSA now; Korean authority, several authorities, re-stamping planned).
- Nav: the link was added to the collapsed menu (`.menu-panel`) on both pages, not to the desktop pill nav. Measured: with a seventh EN pill the header overflowed at every width from 1081 to about 1262px.
- Band order after the change: … status · proves(soft) · pricing · about(soft) · close. `#pricing` lost `section-soft`, `#about` gained it.
- Privacy wording: written as "what sealing sends outside: only hashes". Where the ledger itself runs (on premises or hosted) is not defined in PRODUCT.md, so the page does not claim "full records stay in the hospital".

## A4. Demo honesty

- (a) Tamper panel note, added: "The authority gives its time to the whole second, and its clock and the hospital's are not exactly in step, so a stamp can read a fraction of a second before its entry, as record 3 does (−0.2 s). The page shows the values exactly as recorded." Verified: every FreeTSA `genTime` ends in `.000` (token text: "Accuracy: unspecified"); record 3 entry 21:35:38.163, stamp 21:35:38. The core and the browser verifier both allow 120 s of clock skew.
- (b) Hero note, added: "the time between its steps was shortened for the demo: it was sealed in real time over 60.8 seconds." Verified from `make_sample_ledger.py` (sleeps 19.4 s, 25 s, 15 s) and the records (21:34:52.786 → 21:35:53.631). Checked by `check_site.mjs`.
- (c) "A delivery, sealed minute by minute." → "One delivery, 27 records, sealed as they happened."; "분만 1건을 1분 단위로 봉인했습니다." → "분만 1건, 기록 27건을 발생 즉시 봉인했습니다." Intro now lists the 27: 14 one-minute CTG segments (240 FHR + 240 UC samples at 4 Hz each), 1 gap, 1 decision, 1 consent, 9 EEG readings, 1 delivery. "34 minutes" → "33 minutes" (first CTG sample 22:05:16.042 to delivery 22:38:16.044; now checked). KO chart description "1분 단위 CTG" → "1분 구간 CTG". New PLANNED row "CTG waveform files": the engine seals the sample arrays and a SHA-256 of their JSON (`raw_sha256`), not the monitor's own export file.
- (d) BCI removed: Delivery Ledger tick "EEG and BCI device output" → "Anaesthesia-depth EEG output"; the "communication BCI takes the same path" sentence under the EEG table removed (EN and KO). `#ob-eeg-device` kept.
- (e) Pricing intro: "Set on 9 November 2026" / "2026년 11월 9일 확정" → prices "were set on 9 November 2026. They cover sealing and verification; connecting your EMR, nurse call or sensors, and anything still marked planned above, is scoped and quoted separately." Care Ledger's EMR tick gets "Connecting each system is quoted separately." Price numbers unchanged.
- (f) Value line under the plans: "₩9,900 × 200 beds × 12 months = ₩23,760,000 a year, VAT excluded. The damages reported in the fall case above, KRW 282 million, are about 11.9 times that." (282,240,000 ÷ 23,760,000 = 11.88.)
- (g) Currency: the implied rates differ (₩9,900/$9 = 1,100; ₩390,000/$290 ≈ 1,345) and cannot be made consistent without new prices. USD was dropped on both pages; both now show KRW with "Hospitals in Korea / 국내 의료기관". Reason: outside Korea is already Enterprise-by-quote (PRODUCT.md), and the value line needs KRW. `39만원` → `39만 원`.
- (h) Status-table row "Where this is headed: Serving the world's largest hospitals" / "지향점: 세계 최대 규모 의료기관에 공급" removed. PRODUCT.md still keeps the north star.

## A5. First-screen jargon

- Proof strip: "RFC 3161 time stamps from an independent authority…" → "A time stamp from an independent authority on every record, checked against the authority's own root certificate."; "Ed25519 signatures, with a key the ledger refuses to keep beside its own records." → "A signature kept apart from the records: the ledger will not open if the signing-key file sits in its own folder." Same in KO. The hero has no Ed25519/RFC 3161/Merkle. The technical names stay in How it works, the tamper test and the table.

## A6. Small fixes

- KO CTA "위변조 시험 해 보기" → "위변조 시험해 보기".
- KO "27": "무결성 시험 27개" → "무결성 시험 27종" (status: "27종 모두 통과(봉인 코어 21종, 분만 모듈 6종)"); delivery counts → "기록 27건". `check_site.mjs` updated to the new wording.
- KO English notification text: the guardian message shown in the tamper test is the sealed payload (English) and cannot change without breaking its hash. The hint now gives the Korean meaning: "봉인된 원문은 영문 합성 메시지입니다(야간 침상 이탈 감지, 간호사 19.4초 만에 병상 도착, 낙상 없음, 신체보호대 미사용)." KO How-it-works snippets: "bed-exit radar" → "침상 이탈 레이더", "guardian, insurer" → "보호자, 보험사".
- EN "all 27" → "all 27 records".
- Header: at 1081–1105px the existing EN header already overflowed by 25px. Under 1180px the header gap is now 16px and the pills are padded 8px. Measured: no overflow at 1081, 1100, 1180, 1181, 1280.

## A7. Precedents

- Framing line added (EN): "In the first case the missing record weighed against the hospital; in the last, the times were on record. Sealing puts every chart where the last one stood: each entry on record with its time, and provably unchanged since." KO equivalent.
- The brief's wording ("the decisions turned on whether a record and its times existed … in every case") was not used. The press reports do not support it for case 2 (wet-floor fall; liability on fall prevention) or as the holding in case 3 (the timeline is background).
- Case 2 link `lawwin.co.kr/cases/6083` returns 404. Replaced with the Medical Times report (ID 1151738, 2023-01-25), the only source found with "2억8224만원" and "60%". Labels now say when it was reported: "Reported January 2023", and case 3 "20 November 2025" → "Reported November 2025" (the article does not give the judgment date).
- Statute confirmed and added to the delivery intro: 「의료사고 피해구제 및 의료분쟁 조정 등에 관한 법률」 제56조 (고위험 필수의료행위에 대한 특례), added by 법률 제21694호 (2026.5.26 공포, 2027.5.27 시행). Article 56 bars prosecution once full damages are paid, except for 중대한 과실 (제2조의2: incl. 제2호 설명·동의 누락, 제3호 필요한 모니터링 미실시), no explanation of the accident to the patient or family (제5조의2제1항 단서), or no liability insurance. The old copy ("limits prosecution … when the hospital has monitored as required and met its duty to explain") left out the payment condition; the new copy states it. Verbatim text: `handoff/law-texts.md` §5. No case numbers added.

## A8. About

- Added: "Checking a Testied record needs neither Testied nor any other company: the files and standard tools are enough, as the standalone verifier described at the end of this page shows." (link `/verify/testied_verify.py`). KO equivalent. No entity, registration or responsible person added. SIMUL/RISCON framing unchanged.

## Measured/planned table (rows added, all PLANNED)

Korean time-stamp authority · More than one authority · Long-term re-stamping (the core docstring: "periodic re-stamping (RFC 4998 style); not done here") · CTG waveform files · Correction records.

## Gates

- `uv run --with fonttools --with brotli python -I tools/subset_font.py` → `pretendard-ko-6cd7fcbfb6.woff2` (528 characters); `site.css` and the KO preload were updated by the script.
- `node tools/check_site.mjs` → All 86 checks pass (83 before; new: ward span 60.8 s, delivery span 33 min, 6-minute gap).
- `node --test tests/` → 43/43 pass.
- Headless Chrome via `wrangler dev --port 8790` (stopped afterwards): EN/KO at 1440, 1081 and 390. `scrollWidth == clientWidth` everywhere, the FAQ shows 2 columns on desktop and 1 on mobile, and there were no console errors.

## Lead follow-up (2026-11-10, after the subagent pass)
- Value line changed again: reports of the fall case's damages differ (about KRW 58.46M to KRW 282.24M), so the line no longer claims "about 11.9 times". Both pages now say "even the lower figure is more than twice the annual fee". This supersedes the 11.9x row above.
- PRODUCT.md: "34 minutes" corrected to "33 minutes" for the delivery sample.
- Cross-review (agy) PASS on 2026-11-10; record in ~/.claude/harness/reviews/.

## Owner decisions 2026-11-10 (deployed: `6976836e-926d-4d2b-bca6-494cd255a658`)

Scope: `public/index.html`, `public/ko/index.html`, `public/styles/site.css` (new `state-review` class, amber like planned; font path updated by the subset script), `PRODUCT.md`, `tools/check_site.mjs`. `prod_engine/` read only.

### 1. Contracting party
- Before: no entity on the page.
- After (pricing footer, after the 200-bed line, `hero-note`, sourced from `https://risconlabs.com/company`):
  - EN: "Contracting party: RISCON Co., Ltd. (주식회사 리스콘 · Business Registration No. 578-88-03643 · CEO Yoon Jeong (Claire) Kang · Busan, Republic of Korea). The contract, the data-processing terms and custody of any signing key Testied holds are its responsibility, and checking a record needs no company at all."
  - KO: "계약 주체: 주식회사 리스콘 (RISCON Co., Ltd. · 사업자등록번호 578-88-03643 · 대표이사 강윤정 (Yoon Jeong (Claire) Kang) · 대한민국 부산). 계약, 데이터 처리 조건, Testied가 보관하는 서명 키는 이 회사가 책임지며, 기록 검증에는 어느 회사도 필요하지 않습니다."
- Why pricing, not About: About is a 3-column grid; a fourth item would sit alone on a row. "Any signing key Testied holds" keeps Enterprise (hospital HSM/KMS) accurate.

### 2. Key custody
- `#proves` "Who holds the signing key?": before "…So who holds the key is the hospital's choice, not a matter of trust…" → after: ledger on the hospital server, full records never leave; Testied keeps the key in a separate key management service, kept apart from the ledger, that receives only record hashes; Testied cannot alter (no records), the hospital cannot re-sign alone (no key), together they cannot rewrite records covered by a checkpoint held outside; Enterprise key may sit in the hospital's own HSM/KMS, still kept apart; five-minute late-stamp sentence kept; "This demo signs with a public demo key file; remote signing is planned." The sentence about the key file folder rule was dropped here (it stays in the proof strip).
- `#proves` "What does sealing send outside?": added "On Care Ledger and Delivery Ledger the ledger runs on the hospital's server, so the records themselves stay there" and "as does a request to Testied's key service for a signature". KO equivalent.
- Pricing: new tick on Care Ledger and Delivery Ledger: "Ledger on your hospital server; signing key held by Testied in a separate key service, kept apart from the ledger" + small "Only record hashes go out to be signed. Remote signing is planned; the demo signs with a public demo key file." Enterprise tick unchanged ("…kept apart from the ledger").
- Pricing intro: "They cover sealing and verification; … anything still marked planned above, is scoped and quoted separately" → "They cover sealing, verification and, on Care Ledger and Delivery Ledger, Testied's signing-key service; … the other items still marked planned above, are scoped and quoted separately". Reason: remote signing is now a planned row, and the old sentence would have priced it separately.
- `#status`: new PLANNED row "Remote signing via Testied-held key service (standard plans)" / "Testied 키 관리 서비스 원격 서명(표준 요금제)". Detail states the service keeps its own log of every hash it signs; small "This demo signs with a public demo key file."
- Code check: `EvidenceChain` takes any signer with `sign(bytes) -> bytes`, `public_key_hex`, `key_path` (None for HSM/KMS; the folder check is skipped). It passes only the 32-byte record digest (`record_digest`) or checkpoint digest to `sign`, so a remote signer fits without core changes and really receives hashes only. Because `sign` sees only a digest (no seq), the service cannot refuse a rewrite by itself; its own signing log is what makes a hospital-side re-sign visible. That is why the row names the log.

### 3. Korean time-stamp authority
- `#status` row: "Planned / 계획" → "Under review / 검토 중" (class `state-review`, amber). Detail unchanged (FreeTSA in the demo). Several authorities and re-stamping stay Planned.
- `#proves` answer: "…a recognised Korean authority, more than one authority per record, and re-stamping … are planned" → "a recognised Korean authority is under review, and more than one authority per record and re-stamping … are planned". KO "…국내의 공신력 있는 시점확인 기관은 검토 중이고, … 재시점확인은 계획 단계이며, 위 표에 각각 표시했습니다."

### 4. USD prices restored
- `.price-local` (same slot the pre-pass page used for USD): EN "Hospitals in Korea" → "₩9,900 in Korea · $9 outside Korea (separate list price, not a conversion)" and "₩390,000 in Korea · $290 outside Korea (separate list price, not a conversion)". KO "국내 의료기관" → "국내 9,900원 · 해외 $9 (해외 정가, 환율 환산가 아님)" and "국내 39만 원 · 해외 $290 (해외 정가, 환율 환산가 아님)". Headline amounts stay KRW; the 200-bed line stays KRW.
- Enterprise "for": "1,000 beds or more, or outside Korea" → "1,000 beds or more"; "1,000병상 이상 또는 해외" → "1,000병상 이상".
- PRODUCT.md: Enterprise (1,000+ beds) by quote; USD = separate list prices outside Korea, not conversions. Added "Key custody (decided 2026-11-10)" and "Korean TSA under review" bullets. This supersedes A4(g) above.
- `check_site.mjs`: there was no pricing assertion to update. Added one check per plan: both pages print the KRW and USD figures exactly as PRODUCT.md states them.

### Gates
- `uv run --with fonttools --with brotli python -I tools/subset_font.py` → `pretendard-ko-6803d85836.woff2` (534 characters).
- `node tools/check_site.mjs` → All 88 checks pass (86 + 2 price checks).
- `node --test tests/` → 43/43 pass.
- Headless Chrome via `npx wrangler dev --port 8790` (stopped afterwards), EN/KO at 1440 and 390: `scrollWidth == clientWidth`, no element in #status, #proves, #pricing or #about past the viewport, three plan cards equal height on desktop, no console errors. Screenshots in the session scratchpad (`owner1110/`).
