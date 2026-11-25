Codebase Details Goldfish: REVIEW of /Volumes/Dionyas/RE/testied-site/docs/designs/site_design.md, lines 223-272 (Detailed Implementation Plan + Verification Plan), checked against the Implementation Readiness Standard.

Overall verdict: the plan FAILS the standard. It leaves several design choices to the implementer, which breaks the Zero-Decision Rule. Its file boundary is incomplete, it has no phases, and two of its four items cannot be done as written because of how the current code works. Count: 4 Blockers, 6 Majors, 6 Nits.

Concurrency note: `public/index.html` and `public/ko/index.html` changed at 22:27:21 while I was reviewing, and `public/styles/site.css` at 22:27:32. A mobile `<details class="menu">` nav was added, which moved later content down by about 15 lines. The delivery section, `#room-config` and the script tags are structurally unchanged. Line numbers below refer to the current files.

---

**BLOCKER 1. Item 4 `public/_headers` leaves the decision to the implementer, and part of the action is outside the file boundary**
- Scope: plan lines 251-255; `public/_headers` line 2; doc Goals line 45 and NFR lines 198-201.
- The item says "Decide whether to allow `static.cloudflareinsights.com` or keep blocking it". That is exactly the kind of choice the Zero-Decision Rule forbids.
- The doc has effectively already decided it. Goals say "works without third-party scripts", and the NFR says "no cookies, forms or analytics". Allowing the beacon would contradict both.
- If the beacon stays blocked, `_headers` does not change at all, so marking it "(Modify)" is wrong.
- The real fix, "disable the zone's automatic beacon", is a Cloudflare dashboard setting, not a repo file. The plan gives no steps for it and no way to check it afterwards (for example, no console free of CSP errors on the deployed site, and no `curl -I` check of the header).
- If the other option were chosen, the plan does not give the exact directives. The current CSP has no `https://static.cloudflareinsights.com` in `script-src` and no `https://cloudflareinsights.com` in `connect-src`.

**BLOCKER 2. Item 3 "add a second `#room-config` entry for the delivery room" cannot work with the current code**
- Scope: plan line 249; `public/scripts/room3d.js` lines 6-16, 18-19, 29-35, 52-55, 109-121, 244-250; `#room-config` in index.html line 449 and the same in ko.
- `#room-config` is one JSON object (a single `spz`, `start`, `pins`, `offRoom`, `vendor`, `spzBytes`), not a list. `room3d.js` reads it once with `getElementById("room-config")`. Two elements with the same id is invalid HTML.
- `room3d.js` is built for exactly one room:
  - fixed ids `#room-dialog`, `#room-stage`, `#room-pins`, …;
  - one `started`/`resume`/`pause` state;
  - every `[data-open-room]` button opens the same dialog;
  - pin state comes from the ward `tw:ledger` event and is looked up by `seq`. A delivery room's pins would show the ward ledger's states.
- `room3d.js` is not in the Target Files list.
- Nothing is specified for the room itself:
  - no delivery `.spz` file exists in `public/scene/`, and the plan gives no path for one;
  - no `spzBytes`. `downloadAll` divides by `total`, so a missing value breaks the progress bar;
  - no pin `u`/`v` coordinates, no `start`, no `offRoom`, and no trigger button or attribute;
  - no event name for the delivery ledger.
- The sample case spans two rooms (`subject_id` "LDR-2 (synthetic)" and "OR-1 (synthetic)" in `tools/make_delivery_sample.py`), and the plan does not say which one the scene shows.

**BLOCKER 3. Item 1 "extract into `ledger-core.js` (ES module)": as written it would break the ward demo, and the API is not specified**
- Scope: plan lines 230-234; `verifier.js` lines 5, 52-98, 202-203; index.html/ko line 426 (`<script src="/scripts/verifier.js" defer>`).
- `verifier.js` is a classic-script IIFE. A classic script cannot use a static `import`. Following the plan literally causes a SyntaxError and kills the hero verification.
- The plan does not pick a fix: switch the tag to `type="module"` on both pages, or use a dynamic `import()`. Changing the tag is also missing from item 3.
- The functions to export depend on shared state inside the IIFE:
  - `importKey` sets `edSupported=false` as a side effect, and that flag drives the "warn" state;
  - `sigValid` reads `edKey` from the IIFE's shared variables;
  - `verify` reads `ledger.trusted_public_key_hex` and `ledger.checkpoint`.
- The plan gives no signatures for `canon` / `recordDigest` / `importKey` / `verifyChain`. It does not say how "Ed25519 unsupported" is reported after the extraction, or whether `verifyChain` is the same thing as the `verify(records)` it says to "keep".
- `hex`/`fromHex`/`sha256` are not in the export list, but the insider recompute (line 274) needs them.
- "Add a second instance for `/data/delivery-sample.json`" contradicts item 2, which has `delivery.js` doing that verification. A second `verifier.js` instance would also collide: hard-coded DOM ids (`#hero-status`, `#verdict`, `#checks-body`, `#btn-insider`), tamper wiring tied to `original[1..3]`, and an unconditional `window.__twLedger` / `tw:ledger` dispatch.

**BLOCKER 4. Item 2 `delivery.js` leaves its rendering choices and edge cases to the implementer**
- Scope: plan lines 238-243; `obstetric_evidence_service.py` lines 61-104, 136-179; `tools/make_delivery_sample.py`.
- The field names are correct: `fhr_bpm`, `uc`, `OB0_MONITORING_GAP`, `decision_to_delivery_min`. Everything else is undecided:
  - **Missing samples:** `fhr_bpm` has `null` values (about 1% in the sample), and the service also counts `0` as missing. The plan does not say whether to break the line or interpolate. Interpolating would contradict the "a gap stays visible" copy.
  - **Axes:** no time axis (`segment_start_ms + i*1000/sample_rate_hz`, with 4 Hz × 240 samples per segment). No FHR or UC y-ranges.
  - **Gap fields:** no gap field names (`gap_start_ms`/`gap_end_ms`).
  - **Decision and delivery times:** they have to come from the `event_time_ms` of the `OB2_CLINICAL_DECISION` and `OB5_DELIVERY` records. `decision_to_delivery_min` is only the interval. It can be `null` ("no decision recorded"), and the service uses the *last* decision.
  - **EEG list:** `OB4_EXTERNAL_DEVICE_OUTPUT.output` is an arbitrary dict (the sample has `index`, `signal_quality`, `suppression_ratio`). No format or columns are given, and naming the values would count as "interpreting" them.
  - **Consent:** `OB3_CONSENT` is left out, although the section copy promises "Explanation and consent". Its `compliance_gaps` strings are Korean ("… 누락") and would appear as-is on the English page.
  - **Failure states:** no behaviour for unstamped records (`append` keeps a record unstamped if FreeTSA fails during the 34-minute run), a fetch failure or 404, or a browser without Ed25519 (`sigOk === null`).
  - **CSP:** the policy is `style-src 'self'`, so `style="…"` in markup set through innerHTML is blocked. The SVG must use presentation attributes or set styles directly on the element in JS, as `room3d.js` does. The plan does not state this.
  - **Strings:** no EN/KO strings block (the existing pattern is `#tw-strings` or `config.strings`) and no keys.
  - **Lag display:** the plan does not say whether stamp lag is shown, as the ward table does.

**MAJOR 1. The file boundary is incomplete, and one file is not marked Create/Modify (reported once)**
- Scope: plan lines 225-255.
- `public/scripts/ledger-core.js` appears only inside item 1 and is not listed with `(Create)`.
- Missing entirely:
  - `public/data/delivery-sample.json`: Create. It is generated by the existing `tools/make_delivery_sample.py`, which takes about 34 minutes in real time, needs FreeTSA network access, and exits with "demo key missing" unless `~/.riscon/testied/demo-signing.pem` exists. The plan never cites this tool.
  - `public/scripts/room3d.js`: Modify (see Blocker 2).
  - `public/styles/site.css`: Modify. It needs styles for the trace, gap shading, marker and EEG list. `.ob` is currently a 2-column text grid at lines 1006-1038.
  - `public/scene/<delivery>.spz`: Create.
  - the `<script type="module" src="/scripts/delivery.js">` tag and the verifier tag change on both HTML pages.

**MAJOR 2. Item 3 has no copy or markup, and it misses page facts that would become false**
- Scope: plan lines 247-249; index.html/ko lines 243-260, 93, 269, 273.
- "Replace the delivery section copy" gives no EN or KO replacement text, no container structure, and no element ids for `delivery.js` to attach to.
- Not covered by the plan:
  - the status-table row "Delivery-room records: Planned" (line 273 on both pages), which would contradict a live demo;
  - "17 of 17" on lines 93 and 269 on both pages. The suite in `prod_engine/tests` now has 27 test methods (21 in `test_evidence_seal.py`, 6 in `test_obstetric_evidence.py`), and the Verification Plan runs all of them. That breaks the Goal that every number is measured and dated.

**MAJOR 3. No phases or checkpoints**
- Scope: lines 223-268 as a whole.
- The standard requires phases that each leave the site buildable and testable. The plan depends on two things that do not exist yet: `delivery-sample.json` (its sealing run is still going, per the Open Questions) and the second World Labs world.
- No order or gating is given. A reasonable order: produce the data → extract `ledger-core` with the ward demo still green → `delivery.js` + markup → second room once the asset exists → headers.

**MAJOR 4. The in-browser checks cannot be run as written and cover nothing new**
- Scope: plan lines 262-265; `verifier.js` lines 243-252; `room3d.js` lines 37-43, 169-172.
- Setting `#edit-arrival` from code does nothing unless an `input` event is dispatched, because the listener is on `"input"`.
- "pin 2 `data-state=fail`" only exists after the room has been opened. `.room-pin` elements are created inside `start()`, which needs WebGL2/Wasm and the 4.7 MB download. Before that, `#room-pins` is empty.
- After the insider recompute, the checkpoint fails on `match` (`whyCpMatch`). Its signature stays valid, so the check should say which.
- There are no cases for any new behaviour:
  - the delivery chain showing Verified;
  - gap shading present for the one sealed gap;
  - the decision-to-delivery marker (12.8 min in the sample timeline);
  - 9 EEG rows;
  - the delivery room's pins;
  - the KO page;
  - the 404 and no-Ed25519 states.
- CSP is never exercised. The README's preview server (`python3 -m http.server 8788`) ignores `_headers`, so a CSP violation from `delivery.js` or the `_headers` change would only show up in production.

**MAJOR 5. The capture command depends on unstated setup and asserts nothing**
- Scope: plan lines 266-267; `tools/capture.mjs`.
- It needs a server already running at `http://localhost:8788` (README line 26), Chrome at a fixed macOS path, Node with a built-in WebSocket, and it writes into `.impeccable/review/`.
- It only *logs* `scrollWidth`/`innerWidth` and the `#hero-status` text. There is no overflow assertion. The pass criterion (`sw === iw` for all 4 runs) and a delivery-demo status probe are missing.

**MAJOR 6. The unit-test command does not match the repo and has unstated dependencies**
- Scope: plan lines 259-261; test docstrings; `evidence_seal.py` lines 192-196.
- The tests and README use `uv run --python 3.11 …`; the plan leaves out `--python 3.11`.
- `prod_engine/` is in a different repo (`/Volumes/Dionyas/RE/worldlabs_bci_rea/prod_engine`), so the relative path is ambiguous.
- The tests need an `openssl` command with `ts` on PATH or in `RISCON_OPENSSL`. `TimestampVerifier` raises RuntimeError without it, and `tests/openssl_test_tsa.py` runs `openssl ts -reply`.
- The plan changes no Python file, so this suite only checks the code that produces the sample, not the planned change.

**NIT 1. Item 1's description of the `verify` result is incomplete**
- Scope: line 230; `verifier.js` lines 78-98.
- The actual result is `{rows:[{r, hashOk, linkOk, keyOk, sigOk}], checkpoint:{sigOk, match}}`.
- `sigOk` (row and checkpoint) can be `true`, `false` or `null`; it is `null` when Ed25519 is unavailable, and `render()` relies on that (`=== false`, `=== null` → "Not checked").
- If `keyOk` is false, `sigOk` is forced to `false`.
- That is the contract `ledger-core` has to keep, and the plan should spell it out.

**NIT 2. The JS checks are not the same as the Python verifier, and the plan does not say whether `verifyChain` keeps the gaps**
- Scope: `evidence_seal.py` lines 507-557 and 609-612.
- The JS has no stamp-lag (300 s) or ingest-lag (120 s) checks, does not lowercase keys, and has no seq-contiguity check. Gaps in the sequence still show up indirectly as link or checkpoint failures.
- The obstetric story depends on contemporaneous records, so the plan should state whether these differences are intended.

**NIT 3. `impeccable detect` cannot be run as written**
- Scope: line 268.
- `impeccable` is not on PATH; the command is at `~/.claude/skills/impeccable/scripts/impeccable`. No targets or arguments are given.
- "Zero findings" holds only with the `cramped-padding` suppressions for both pages in `.impeccable/config.json`.

**NIT 4. Payload size is not addressed**
- Scope: NFR line 202 vs item 2.
- By my estimate, `delivery-sample.json` is about 200 KB: 27 records, 28 TSA tokens, and 14 CTG segments of 480 samples each. The NFR says "~40 KB JSON".
- The plan does not say whether the file loads with the page or only when the section is reached.

**NIT 5. Key reuse is not stated**
- Scope: `tools/make_delivery_sample.py` lines 15-19.
- The delivery sample reuses the same demo key, so the key printed on the page (`8245cf25…4b41` / `00793eba…e844`) also covers it. The plan should say so, because the Open Questions call out hand-updating that key.

**NIT 6. Large nonces lose precision**
- Scope: `public/data/sample-ledger.json` checkpoint, first 2 KB.
- `tsa_nonce` (6427881509602351254) is larger than 2^53, so `JSON.parse` loses digits. It does no harm today because the browser never checks the nonce, but `delivery.js` must not display or re-export it.

**References that do exist:** `tools/capture.mjs`, `tools/make_delivery_sample.py`, `prod_engine/tests/test_obstetric_evidence.py`, and `tests/openssl_test_tsa.py`.

Key files:
- /Volumes/Dionyas/RE/testied-site/docs/designs/site_design.md
- /Volumes/Dionyas/RE/testied-site/public/scripts/verifier.js
- /Volumes/Dionyas/RE/testied-site/public/scripts/room3d.js
- /Volumes/Dionyas/RE/testied-site/public/index.html
- /Volumes/Dionyas/RE/testied-site/public/ko/index.html
- /Volumes/Dionyas/RE/testied-site/public/_headers
- /Volumes/Dionyas/RE/testied-site/tools/make_delivery_sample.py
- /Volumes/Dionyas/RE/testied-site/tools/capture.mjs
- /Volumes/Dionyas/RE/worldlabs_bci_rea/prod_engine/obstetric_evidence_service.py
- /Volumes/Dionyas/RE/worldlabs_bci_rea/prod_engine/evidence_seal.py
