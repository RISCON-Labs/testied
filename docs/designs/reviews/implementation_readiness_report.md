Implementation Readiness Goldfish: REVIEW of `docs/designs/site_design.md`, lines 223–272 (Detailed Implementation Plan + Verification Plan)

Overall verdict: **FAILS the Implementation Readiness Standard.** One item openly hands a decision to the implementer (`_headers`). The new modules have no API contracts. The file boundary leaves out at least four files that must change. The delivery demo and the delivery 3D room depend on data and assets that do not exist yet (`public/data/delivery-sample.json` and a second `.spz` are both missing on disk). The plan is not split into phases, and the Verification Plan has no checks for the new feature.

---

### Blockers

**1. `_headers` item explicitly leaves the decision to the implementer**
- **Severity**: Blocker
- **Affected Scope**: Item 4, lines 251–255. `public/_headers`.
- **Finding & Guidance**: "Decide whether to allow `static.cloudflareinsights.com` or keep blocking it" breaks the Zero-Decision Rule word for word. The document's own Goals (line 45: no third-party scripts) and Non-Goals/NFR (lines 52 and 201: no analytics) already settle it: keep blocking. In that case `public/_headers` does not change, so the item should not be labelled "Modify". The real work is outside the repository: a Cloudflare zone setting (Web Analytics / RUM automatic injection for `testied.risconlabs.com`). The plan must name:
  - the exact setting or API call,
  - who performs it,
  - how to confirm it worked: no `cloudflareinsights` request and no CSP console error on page load.

**2. A "second `#room-config` entry" is not implementable as written, and `room3d.js` is outside the file boundary**
- **Severity**: Blocker
- **Affected Scope**: Item 3, line 249. Also `public/scripts/room3d.js`, which is not listed. Open Question at lines 66–67.
- **Finding & Guidance**:
  - **Duplicate ID.** Element IDs must be unique. `room3d.js` line 6 reads only `getElementById("room-config")`.
  - **Single-instance module.** It is hard-wired to one `#room-dialog`, `#room-stage`, `#room-pins` and `#room-offroom`, and it keeps one module-global state (`started`, `resume`, `pause`). Every `[data-open-room]` button opens that same room (lines 244–250).
  - **Event clash.** Pins follow the `tw:ledger` event and match rows by `seq` (lines 29–35, 52–55). Both ledgers start at seq 1, so a delivery ledger on the same event would overwrite the ward pins.
  - **Missing inputs.** The delivery world is "still generating". The plan gives no filename, `spzBytes`, `start`, `yawOffsetDeg`, pin `u/v`/labels/`offRoom`, which record types get pins, strings, or dialog title.
  - **The plan must specify:**
    - (a) the config mechanism, e.g. `#room-config-ward` and `#room-config-delivery`, chosen through a `data-open-room="delivery"` attribute value;
    - (b) the `room3d.js` refactor, i.e. one dialog with per-config scene state, or two dialogs;
    - (c) a separate event name, or a `ledgerId` field in `detail`, emitted by `delivery.js`;
    - (d) the full delivery config JSON;
    - (e) the asset path under `public/scene/`.
  - Otherwise, move the delivery room into a later phase gated on the world finishing.

**3. The `ledger-core.js` extraction has no API contract and no loading strategy**
- **Severity**: Blocker
- **Affected Scope**: Item 1, lines 227–234. Files: `public/scripts/verifier.js`, the new `public/scripts/ledger-core.js`, and both HTML pages.
- **Finding & Guidance**:
  - **Classic script vs module.** `verifier.js` is a classic deferred IIFE (`index.html` line 426: `<script src="/scripts/verifier.js" defer>`; the Architecture section on line 126 calls it "classic script"). It cannot statically `import` from an ES module. The plan must choose one:
    - convert it to `type="module"`, which changes the script tag in both pages and keeps document order with `room3d.js`; or
    - load the core with dynamic `import()`.
  - **No signatures.** `verifyChain` has no signature or return type. Today `verify()` reads `ledger.trusted_public_key_hex`, `ledger.checkpoint` and `edKey` from the closure (lines 78–98). The plan must give the exact signature, e.g. `verifyChain(records, checkpoint, trustedKeyHex, cryptoKey) → {rows:[{r,hashOk,linkOk,keyOk,sigOk}], checkpoint:{sigOk,match}}`, and say whether `rows` keeps `r`.
  - **Ed25519-unsupported signal.** `importKey` currently sets a module-level `edSupported = false` (line 64). The "warn" state depends on it (line 130). The plan must define how an exported `importKey` reports "unsupported", e.g. by returning `null`.
  - **Export list is incomplete.** `verifier.js` still needs `hex` for the insider recompute (line 274), `canon` for `setPayload` (line 220), and `fromHex`/`sha256`. The plan must list every export, or state which helpers stay duplicated.
  - **Wording.** Line 231's "Add a second instance for `/data/delivery-sample.json`" can be read as `verifier.js` loading the second file. Item 2 implies `delivery.js` does it. Say plainly that `verifier.js` keeps loading only `/data/sample-ledger.json`.

**4. `delivery.js` is a feature summary, not an implementation spec**
- **Severity**: Blocker
- **Affected Scope**: Item 2, lines 236–243. Files: `public/scripts/delivery.js` and `public/data/delivery-sample.json`, which does not exist yet.
- **Finding & Guidance**: These decisions are all left open:
  - **Data source.** The file is produced by `tools/make_delivery_sample.py`, a real-time run of about 34 minutes against FreeTSA. The plan never names that generator, its output, or a "file exists and verifies" precondition.
  - **DOM contract.** Container, status and trace element IDs are not given.
  - **Strings.** No JSON block ID or keys for the English and Korean strings. `verifier.js` uses `#tw-strings`; nothing equivalent is defined.
  - **Status states.** No ok/warn/fail/load-failed/no-crypto behaviour and copy for the delivery demo.
  - **Tamper control.** Is there one or not?
  - **SVG geometry.** No viewBox, FHR and UC axis ranges (e.g. 50–210 bpm and 0–100), time axis (`segment_start_ms + i*1000/sample_rate_hz`), or how 14 segments are joined.
  - **Missing samples.** The sealing module counts both `None` and `0` as missing (`obstetric_evidence_service.py` line 89). The plan must say whether the line breaks at both.
  - **Gap shading.** It should use `gap_start_ms`→`gap_end_ms`. Its colour is undefined; line 166 reserves red for failed checks and amber for planned items.
  - **Decision and delivery markers.** "Mark the decision and delivery times with the sealed `decision_to_delivery_min`" is unclear. The times come from the `event_time_ms` of the `OB2_CLINICAL_DECISION` and `OB5_DELIVERY` records; the minutes value is the label. Say so, and say whether the browser re-subtracts.
  - **EEG list.** "List external EEG outputs as sent" has no columns. The candidate fields are `output` (an arbitrary dict, here `index`, `signal_quality`, `suppression_ratio`), `vendor`, `serial`, `vendor_declared_regulatory_status`, `device_class_description` and `event_time_ms`. Is `output` printed as raw JSON?
  - **Consent record.** `OB3_CONSENT` is in the sample but not mentioned. Its `compliance_gaps` strings are Korean even on the English page.
  - **Per-record display.** Show per-record checks, TSA tokens and downloads or not? Note that `tsa_token_b64` can be `null` per the generator, and `verifier.js` line 296 `atob()` would throw on null.
  - **Narrow layout.** No 390 px behaviour for the SVG and the list.
  - **Accessibility.** No text alternative for the trace.

---

### Major

**5. The file boundary is incomplete**
- **Severity**: Major
- **Affected Scope**: "Target Files to Create/Modify", lines 225–255.
- **Finding & Guidance**: An allowlist built from the plan would block required edits. Missing entries:
  - `public/scripts/ledger-core.js` (Create): only mentioned inside item 1.
  - `public/scripts/room3d.js` (Modify): see Blocker 2.
  - `public/styles/site.css` (Modify): trace, gap, EEG list and narrow-layout styles; the current `.ob` rules sit around site.css lines 930–960 and 1177.
  - `public/data/delivery-sample.json` (generated by `tools/make_delivery_sample.py`).
  - The delivery scene asset(s) under `public/scene/`.
  - Possibly `docs/designs/site_design.md` itself, for the NFR figures.

**6. The HTML changes are underspecified and leave contradictory page facts**
- **Severity**: Major
- **Affected Scope**: Item 3, lines 245–249. Files: `public/index.html` (delivery section now at lines 243–260; status rows at lines 269 and 273; Measured strip at line 93) and `public/ko/index.html`.
- **Finding & Guidance**:
  - **Section copy.** The plan gives no new markup or copy in either language. The heading "Delivery rooms are next." and "Planned, not yet built." both need replacement text.
  - **Script tags.** No `<script type="module" src="/scripts/delivery.js">` tag is listed, nor the `verifier.js` tag change from Blocker 3.
  - **Status row.** The "Delivery-room records — Planned" row would contradict a live demo. Line 43's goal (measured with a date, or labelled planned) requires new row text and state.
  - **Test count.** The page prints "17 of 17" integrity tests, at line 93 and line 269. `prod_engine/tests` now defines 21 test methods in `test_evidence_seal.py` and 6 in `test_obstetric_evidence.py`. The plan should require replacing the figure, with its date, from the Unit Test run output.

**7. No phases and no gates on external dependencies**
- **Severity**: Major
- **Affected Scope**: The whole Detailed Implementation Plan.
- **Finding & Guidance**: The Standard requires incremental phases, each leaving the site stable. A suggested split:
  1. Extract `ledger-core.js` and re-run the ward regression checks.
  2. Delivery demo, gated on `delivery-sample.json` existing and on export-time `verification_at_export.valid === true`.
  3. Delivery 3D room, gated on the World Labs asset.
  4. CSP and beacon change.

  Each phase needs its own exit checks.

**8. The Verification Plan has no checks for the new feature**
- **Severity**: Major
- **Affected Scope**: Lines 257–268.
- **Finding & Guidance**: Only the existing ward CUJ 2 is checked. Add assertions derived from the generator's fixed timeline:
  - 27 records verified (10+4 CTG segments, 1 gap, 1 decision, 1 consent, 9 EEG outputs, 1 delivery) plus the checkpoint, and the delivery status reads "Verified";
  - exactly one shaded gap covering minutes 10–16 (`gap_minutes` 6.0);
  - a decision-to-delivery label equal to the sealed value (about 12.8 min);
  - 9 EEG rows;
  - the same checks on `/ko/`;
  - no horizontal overflow at 390 px with the SVG present;
  - `delivery-sample.json` and `sample-ledger.json` carry the same `trusted_public_key_hex`, since one fingerprint is printed in the copy;
  - after the extraction, the ward sample still verifies, with the same per-record booleans as before.

**9. The existing in-browser checks cannot be executed as written**
- **Severity**: Major
- **Affected Scope**: Lines 262–267.
- **Finding & Guidance**:
  - **Pin 2.** `.room-pin[data-seq="2"]` is only created inside `start()` (`room3d.js` lines 169–171), after the 4.7 MB download. Either require "open the room first", or assert on `#room-pin-list` / `#room-offroom`, which render at load.
  - **Harness.** No harness is named. `tools/capture.mjs` only takes screenshots and prints `scrollWidth`/`innerWidth` and `#hero-status`. It sets no values and asserts nothing.
  - **Input events.** Setting `#edit-arrival` from code needs an `input` event dispatched.
  - **Pass rule.** "No horizontal overflow" needs a rule, e.g. `scrollWidth <= innerWidth`, enforced by script or by reading the printed output.
  - **Server.** `capture.mjs` expects a server at `http://localhost:8788`. The plan gives no command to start it, e.g. `npx wrangler@4 dev --port 8788`.
  - **`impeccable detect`.** Its exact invocation and target path are not given.

**10. The page-weight figure goes stale and the load strategy is undecided**
- **Severity**: Major
- **Affected Scope**: Item 2; NFR "Performance" at lines 202–204 (context).
- **Finding & Guidance**: Each RFC 3161 token in the current export is 6,180 base64 characters. The delivery sample has 28 tokens (27 records plus the checkpoint) and 14 CTG payloads of 480 samples each. That comes to roughly 200–250 KB, against the NFR's "~40 KB JSON". The plan must choose between:
  - fetching at load, or
  - fetching lazily, e.g. when `#delivery` nears the viewport via IntersectionObserver;

  and it must update the NFR figure.

---

### Nits

**11. The unit-test command is ambiguous and covers none of the changed files**
- **Severity**: Nit
- **Affected Scope**: Lines 259–261.
- **Finding & Guidance**: `prod_engine/` belongs to another repository. Give the absolute path, `/Volumes/Dionyas/RE/worldlabs_bci_rea/prod_engine`. The test file's own docstring pins `--python 3.11`; the plan omits it. These Python tests touch none of the JS or HTML files being changed. That is acceptable only if the browser checks in Findings 8 and 9 are made concrete.

**12. Constraints `delivery.js` must state up front**
- **Severity**: Nit
- **Affected Scope**: Item 2.
- **Finding & Guidance**:
  - **CSP.** Under `style-src 'self'`, `style="…"` attributes inside SVG markup inserted with `innerHTML` are blocked. Use presentation attributes or classes, as `verifier.js` already does.
  - **No interpretation.** The trace must carry no annotations beyond sealed facts: no labelled decelerations, no "adequate depth" wording on EEG values. This follows the Overview's "never interprets clinical data" and the module's `interpretation: NONE`.
  - **Inner digests.** If the page shows `raw_sha256` or `output_sha256`, say whether the browser recomputes them. Python `_sha256_json` uses `json.dumps(separators=(",",":"))` with no `sort_keys` and `ensure_ascii=True`, so reusing `canon` would only match by coincidence of key order.

---

Files reviewed:
- /Volumes/Dionyas/RE/testied-site/docs/designs/site_design.md
- /Volumes/Dionyas/RE/testied-site/public/index.html (it changed on disk during the review; current line numbers are cited)
- /Volumes/Dionyas/RE/testied-site/public/ko/index.html
- /Volumes/Dionyas/RE/testied-site/public/scripts/verifier.js
- /Volumes/Dionyas/RE/testied-site/public/scripts/room3d.js
- /Volumes/Dionyas/RE/testied-site/public/_headers
- /Volumes/Dionyas/RE/testied-site/tools/make_delivery_sample.py
- /Volumes/Dionyas/RE/testied-site/tools/capture.mjs
- /Volumes/Dionyas/RE/worldlabs_bci_rea/prod_engine/obstetric_evidence_service.py
- /Volumes/Dionyas/RE/worldlabs_bci_rea/prod_engine/tests/
