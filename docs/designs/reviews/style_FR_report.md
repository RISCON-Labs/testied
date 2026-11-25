**Style Goldfish report: site_design.md, lines 1–222**

The caller gave no Mode, so I ran a REVIEW (document audit). I checked the document's claims against `public/` (index.html, ko/index.html, verifier.js, room3d.js, site.css, _headers, sample-ledger.json, file sizes) and against `prod_engine/evidence_seal.py`. No files were changed.

There are no Blockers: 10 Major findings and 17 Nits.

---

### Major

**1. Severity: Major. Scope: lines 35, 78, 130 vs line 201 ("real" vs "synthetic").**
- **Rationale:** Three places call the sample real: "a real sealed record is being verified" (35), CUJ 1 "checks that the sample is real" (78), and "export of a real sealed chain" (130). Line 201 says "Sample data is synthetic."
- A new reader cannot tell which parts are real. The evidence already words this precisely:
  - `sample-ledger.json` has `synthetic_incident: true` and the note "Synthetic incident sealed with the production sealing code, a public demo key and FreeTSA RFC 3161 tokens."
  - index.html:63 says "The sample incident on this page is synthetic. Its hashes, signatures and FreeTSA time stamps are real."
- **Action:** CALIBRATE. Use that split wording in all four places. Rename CUJ 1 to something like "checks that the seals verify".

**2. Severity: Major. Scope: line 17, "provably unaltered".**
- **Rationale:** The claim goes beyond what the design verifies:
  - The browser does not verify the RFC 3161 tokens (Non-Goals, line 53).
  - The trusted key comes from the same JSON file being verified (lines 157–158).
  - The tamper demo only covers an insider *without* the key.
- What the page shows is tamper-evidence against a published key.
- **Action:** CALIBRATE. For example: "show that any change after sealing is detectable, using a published key and independent time stamps."

**3. Severity: Major. Scope: lines 11–13, present-tense capability.**
- **Rationale:** "It takes events that hospital systems already produce (bed-exit sensors, nurse call, staff badges, EMR entries, fetal monitors, external EEG devices)" states a current capability. The page's own status table (index.html:258, 260) lists "Integrations: Planned (EMR, nurse call and bed-exit sensor vendors)" and "Delivery-room records: Planned".
- Line 27 asks the site to "keep measured facts apart from plans"; this sentence mixes them.
- **Action:** CALIBRATE. Write "is designed to take…", or list which sources the sealing core accepts today.

**4. Severity: Major. Scope: lines 30, 40, 99–107, "walk-in 3D room" / "walks into the room".**
- **Rationale:** room3d.js sets `enablePan = false` and `enableZoom = false`, and keeps the camera at the origin. The visitor can only rotate the view from one fixed point. "Walk-in" describes movement that does not exist.
- The button label is product copy and can stay. The design text should describe the behaviour as built.
- **Action:** CALIBRATE. For example: "a 360° look-around view from a fixed viewpoint."

**5. Severity: Major. Scope: line 42 (Goal 3), "see each sealed record as a pin".**
- **Rationale:** `#room-config` has pins only for records 1–3. Record 4 ("Guardian notified") sits in `offRoom` and appears in a strip, not as an in-room pin.
- **Action:** CALIBRATE. For example: "records that happened in the room appear as pins; records that happened elsewhere are listed in an off-room strip; all follow the live verification state."

**6. Severity: Major. Scope: line 43 (Goal 4) vs line 47 (Goal 6).**
- **Rationale:** Goal 4 says "Every number on the page is either measured with a date or labelled planned or target." Goal 6 publishes prices, which are neither. The page also shows other numbers that fall outside both labels, such as the 27 May 2027 legal date.
- The two goals cannot both be met as written.
- **Action:** CALIBRATE. Narrow Goal 4 to performance and outcome figures, or name prices and legal dates as exceptions.
- Out of range, same issue: index.html:250 repeats Goal 4's wording, and README "원칙" says prices are not written ("가격 … 적지 않습니다"), which contradicts both the page and Goal 6.

**7. Severity: Major. Scope: lines 68–69 and 103, download size.**
- **Rationale:** The byte counts in `#room-config` sum to 4,939,238 B. That is 4.94 MB in decimal units or 4.71 MiB.
  - The document says "about 4.7 MB" (the MiB figure).
  - The itemized parts use decimal MB ("Spark 2.85 MB, three.js 0.8 MB, the 1.2 MB splat") and add up to 4.85.
  - The list leaves out OrbitControls.js and Pass.js (45 KB).
  - The page button says "about 5 MB" (decimal), while the progress bar shows MiB (`mb()` divides by 1048576).
- **Action:** CALIBRATE. Pick one unit, state the exact byte total, list all five vendor files, and note which unit the progress bar uses.

**8. Severity: Major. Scope: lines 60–74, Open Questions.**
- **Rationale:** None of the five items is phrased as a question, and none names the decision an operator has to make. Several use wording that will go out of date: "still reads", "now exist", "is being sealed", "still generating", "once the sample finishes". Per item:
  - **Delivery-room section:** CALIBRATE. Cite the evidence (`prod_engine/obstetric_evidence_service.py`, `tests/test_obstetric_evidence.py`, `tools/make_delivery_sample.py`), then state the decision: what triggers changing "Planned, not yet built".
  - **Delivery-room 3D scene:** CALIBRATE. State what has to exist (a world ID or file) before the pins are configured.
  - **Cold-load cost:** RELOCATE into the "Smaller 3D payload" Future Improvement as its motivation, or state the decision: accept the cost, or adopt `.rad`.
  - **Cloudflare beacon:** CALIBRATE into a decision: turn off the injected analytics on the zone, or accept the console error. Allowing the script in the CSP would break Goal 5 and the NFR.
  - **Sample regeneration:** RELOCATE. This is an operating step. README "샘플 원장 다시 만들기" already documents it; link to that instead.

**9. Severity: Major. Scope: line 69, "First open takes several seconds on a fast line."**
- **Rationale:** No measurement, connection speed or date backs this. "Several" and "fast line" are not measurable, which goes against Goal 4's own standard.
- **Action:** CALIBRATE. Give a measured time with throughput, device and date, or DROP the sentence.

**10. Severity: Major. Scope: lines 202–204, Performance NFR.**
- **Rationale:**
  - Pretendard (2,057,688 B) loads only under `html:lang(ko)` (site.css:58). The English page loads about 46 KB of fonts, not "~2.1 MB Korean, ~45 KB Latin". The sentence reads as one combined page weight.
  - The list leaves out HTML (about 35–37 KB per page), site.css (about 30 KB) and the two scripts (about 25 KB).
  - "~40 KB JSON": sample-ledger.json is 36.9 KB, and the inline JSON blocks are counted inside the HTML.
  - No budget or target is stated, so this is a measurement listed under requirements.
- **Action:** CALIBRATE. Give per-page totals for `/` and `/ko/` with a measurement date, and add a budget if one applies.

---

### Nits

**11. Lines 152–158, "matches the Python sealing core exactly".**
- **Rationale:** The match holds for the current header schema, which has only ints and hex strings. Domain string, sorted keys, separators and checkpoint body keys all agree with `evidence_seal.py` lines 48, 59–60 and 89–92. The evidence is that the browser verifies the 4-record sample produced by that code; there is no cross-implementation test.
- **Action:** CALIBRATE. Replace "exactly" with that scope and evidence.

**12. Line 200, "no inline scripts".**
- **Rationale:** Each page has two inline `<script type="application/json">` blocks (`#tw-strings`, `#room-config`).
- **Action:** CALIBRATE to "no inline executable scripts (inline JSON data blocks only)".

**13. Line 167, "One authored motion".**
- **Rationale:** The code has other motion: the eased turn when a pin is pressed (room3d.js loop) and the indeterminate progress state. "Authored" is also jargon.
- **Action:** CALIBRATE. Say "one decorative motion", or list every animation.

**14. Line 105, "Pins in view sit on the bed edge and rails".**
- **Rationale:** There is no capture of the 3D room in `.impeccable/review/`, and Non-Goals (line 56) says pin positions are not measurements.
- **Action:** CALIBRATE to the testable behaviour: pins are drawn at their configured panorama (u, v) directions.

**15. Line 149, "dynamic import (from HTTP cache)".**
- **Rationale:** Stated as fact, but nothing in the document shows it was measured.
- **Action:** CALIBRATE. Write "expected from HTTP cache (`/vendor/*` is `immutable`)", or cite a network trace.

**16. Lines 37–39, Goal 2.**
- **Rationale:**
  - "any of three fields in the sample record": the three fields belong to three different records (2: nurse response latency, 3: restraint applied, 4: guardian message).
  - "fail at the right record" is vague; "at the edited record" is precise.

**17. Line 35, "within one screen".**
- **Rationale:** No viewport is defined. Name one, for example "above the fold at 1440×900 and 390×844".

**18. Lines 45–46 (Goal 5).**
- **Rationale:** "works" and "strict" are not measurable. "Without third-party scripts" also clashes with lines 70–71, where Cloudflare injects a script (blocked).
- **Action:** CALIBRATE to "no third-party script executes; CSP as in NFR".

**19. Lines 28, 176, 183, 191: inconsistent decision-maker names.**
- **Rationale:** The same role appears as "the user", "the founder" and "author". A new reader does not know who "the user" is. Pick one role name.
- Line 28's parenthetical decision record belongs in Alternatives, not in the problem statement.

**20. Jargon and subjective wording.**
- **Rationale:** Each of these is either vague or a judgment rather than a fact:
  - "the category standard … quality bar" (28–29)
  - "distinctive parts" (29)
  - "must convince" (16)
  - "a fully orchestrated company built by simul.risconlabs.com" (19–20): define "fully orchestrated" in one clause; a URL does not build a company.
  - "reads as evasive" (175)
  - "prices are a trust device" (176)
  - "the trustworthy path" (183): state the reason instead, i.e. an independent implementation, so verification does not depend on Testied code.
  - "a large new attack surface" (182): unquantified.

**21. Line 24, "A company with no history cannot ask hospitals to trust a claim about integrity."**
- **Rationale:** A rhetorical absolute. State the design constraint instead, for example: "With no track record to cite, the site lets visitors check the claim themselves."

**22. Lines 83–87, CUJ 1 "Then".**
- **Rationale:** One sentence of about 60 words with five actions. Split it into an ordered list of checks followed by the status change.

**23. Lines 94–97, CUJ 2.**
- **Rationale:** The "Then" holds two more "When" steps (the "Recompute…" press and the "Restore…" press). Split them into Given/When/Then steps or separate CUJs.

**24. Lines 103 and 107, CUJ 3.**
- **Rationale:** "fills as 4.7 MB download" is ungrammatical ("as the … downloads"). "where available" should state the fallback: the button is hidden.

**25. Lines 119 vs 135–136.**
- **Rationale:** "No build step" sits beside "bare 'three' imports rewritten". Say the rewrite was a one-time change made when vendoring.

**26. Line 146, event notation `{seq, ok, tsa time, hash}`.**
- **Rationale:** The actual event detail is `{rows: [{seq, ok, tsa_gen_time_ms, hash}]}`. Use the real field names.

**27. Line 161, "where the panorama was taken".**
- **Rationale:** "Taken" suggests a photograph, but the world is generated. Write "the panorama's viewpoint".

**28. Lines 205–206, Rollout.**
- **Rationale:** No rollback command is named. The approval gate from README ("배포 (대표님 승인 후에만)") is missing.
- **Action:** CALIBRATE. Add the command and the gate.

---

### Checked and kept (not findings)

- "It never interprets clinical data" (14): matches the payload marker `interpretation: "NONE (ledger does not interpret sensor data)"`.
- The CUJ 2 failure pattern matches verifier.js: record 2's hash fails; after "Recompute", signatures for records 2–4 and the checkpoint match fail.
- CSP directives quoted on lines 198–200 match `_headers`.
- No `style="` attributes in either HTML page.
- three.js 0.187.0 is confirmed from the vendored file headers. I could not confirm Spark 2.4.0 from the minified file.
- Image 31,508 B and Latin fonts about 46 KB match the document.
- The obstetric module and its tests exist, so line 63's claim holds; the path just needs citing.
