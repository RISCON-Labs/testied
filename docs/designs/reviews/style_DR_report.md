Style Goldfish report. Mode: REVIEW. Target: /Volumes/Dionyas/RE/testied-site/docs/designs/site_design.md, lines 223-272.

Summary: The range is terse. It has no hyperbole, buzzwords, filler or subjective quality judgments. The problems are precision, internal consistency and claim calibration. I checked the claims against the code in public/scripts/verifier.js, public/scripts/room3d.js, public/index.html, tools/capture.mjs, tools/make_delivery_sample.py and /Volumes/Dionyas/RE/worldlabs_bci_rea/prod_engine/obstetric_evidence_service.py. Some statements are correct and are not findings (KEEP): the `verify()` field names, and the expected CUJ 2 failures "record 2 hash fail" and "signatures 2-4 plus checkpoint fail". Both match verifier.js.

---

**F1. Severity: Major. Scope: lines 230-234 (item 1, verifier.js)**
Style rationale: "Add a second instance for `/data/delivery-sample.json`" is vague and conflicts with item 2.
- verifier.js is a single IIFE (`(() => { ... })()`) that cannot be instantiated, so "instance" has no clear meaning.
- Item 2 (lines 239-240) gives the job of fetching and verifying delivery-sample.json to delivery.js. The two items name different owners for the same task.

Rewrite as one statement, for example: "verifier.js keeps verifying sample-ledger.json only; delivery.js verifies delivery-sample.json through ledger-core.js."

**F2. Severity: Major. Scope: lines 229-234 (module loading not stated)**
Style rationale: Pulling helpers into an ES module has a consequence the plan does not state.
- verifier.js loads as a classic script: index.html line 411 `<script src="/scripts/verifier.js" defer>`, and the Technical Plan calls it a "classic script".
- A classic script cannot statically `import` ledger-core.js.

The plan must say which of these it means:
- (a) verifier.js becomes `type="module"`. Then "Type / Scope: Browser script" (line 229) is wrong after the change, and item 3 must list the `<script>` tag change in both index.html files.
- (b) verifier.js uses dynamic `import()`.

**F3. Severity: Major. Scope: lines 230-234 (export names)**
Style rationale: Two names describe one API without saying how they relate.
- "Keep `verify(records)`" and "exporting ... `verifyChain`" sit side by side. `verifyChain` does not exist today, and the plan does not say whether it renames, wraps or replaces `verify`.
- `verify` is not a pure function of `records`. It reads `ledger.trusted_public_key_hex` and `ledger.checkpoint` from the closure (verifier.js lines 79 and 93). A shared `verifyChain` therefore needs the trusted key and checkpoint as parameters, and the plan should state its signature.
- "Ed25519 helpers" leaves out `sigValid`, which `verify` needs.
- "canonical header" undersells `canon`: it is a general sorted-key JSON serialiser and is also used for the checkpoint body. Call it "canonical JSON serialiser".
- Minor: the real return value is `{rows: [{r, hashOk, linkOk, keyOk, sigOk}], checkpoint: {sigOk, match}}`. State the wrapper.

**F4. Severity: Major. Scope: lines 242-243 (item 2)**
Style rationale: "mark the decision and delivery times with the sealed `decision_to_delivery_min`" treats one duration as if it were two timestamps. In obstetric_evidence_service.py:
- The decision time is `event_time_ms` of the `OB2_CLINICAL_DECISION` record.
- The delivery time is `event_time_ms` of the `OB5_DELIVERY` record.
- `decision_to_delivery_min` is a payload field on the OB5 record.

Read literally, the sentence invites working the times out from the duration. Name every input by record type and field:
- `fhr_bpm`/`uc` from `OB1_CTG_SEGMENT` payloads
- gap shading from `OB0_MONITORING_GAP` `gap_start_ms`/`gap_end_ms`
- markers from the OB2/OB5 `event_time_ms`
- the label from OB5 `decision_to_delivery_min`

**F5. Severity: Nit. Scope: line 243**
Style rationale: "list external EEG outputs as sent" can mean "verbatim" or "labelled sent". The source comment ("exactly as sent") means verbatim. The Overview says the product never interprets clinical data, so state it exactly: "list each `OB4_EXTERNAL_DEVICE_OUTPUT` record's `output` verbatim, with `device_class`, `vendor` and `vendor_declared_regulatory_status`, and without interpretation."

**F6. Severity: Major. Scope: lines 236-249 vs Future Improvements (lines 217-218) and Open Questions**
Style rationale: The Detailed Plan builds the "Delivery-room demo" (CTG trace, gap shading, decision-to-delivery marker, EEG rows, its own 3D room). Future Improvements lists that same demo as future work. A fresh reader cannot tell whether it is in scope for this change.

The plan also depends on two inputs it does not list as Target Files or preconditions:
- `/data/delivery-sample.json` is not in public/data yet. It is written by tools/make_delivery_sample.py.
- The second World Labs scene is still generating, per Open Questions.

Action (CALIBRATE): state both preconditions, with the generator command and the scene file path, and remove the delivery demo from Future Improvements.

**F7. Severity: Major. Scope: lines 248-249 (item 3, "second `#room-config` entry")**
Style rationale: `#room-config` is an element id. room3d.js line 6 reads it with `document.getElementById("room-config")`, so a second element with the same id is invalid HTML and is never read. "Entry" could also mean a second key inside the existing JSON block.

State the mechanism: a separate id, or a keyed config, and how room3d.js picks between rooms. room3d.js reads a single config, so it must change, but it is missing from the Target Files list. Add it.

**F8. Severity: Major. Scope: line 248 (item 3, "Replace the delivery section copy")**
Style rationale: The text does not say which copy changes. The section currently has the heading "Delivery rooms are next." (index.html line 231) and the status row "Delivery-room records: Planned" (line 258). The Goals require every item to be measured with a date or labelled planned/target.

Action (CALIBRATE): state the new heading and the new status label for the delivery row, for example "synthetic sample, sealed <date>". Otherwise the page either keeps "Planned" next to a live demo or overstates it as production.

**F9. Severity: Major. Scope: lines 251-255 (item 4, `_headers`)**
Style rationale: This entry is an open choice, not a proposed change. Action: RELOCATE it to Open Questions, which already lists "Cloudflare beacon", or state the decision.

The document has in effect already decided it. Non-Goals ("No backend, forms, accounts or analytics") and the security requirement ("no cookies, forms or analytics") rule out allowing `static.cloudflareinsights.com`.

The file target is also wrong:
- "disable the zone's automatic beacon" is a Cloudflare zone/dashboard setting, not a `_headers` edit.
- If blocking stays, `_headers` does not change, so "(Modify)" is inaccurate.

Suggested text: "No change to `_headers`; turn off automatic Web Analytics injection for the zone in the Cloudflare dashboard (operator step)."

**F10. Severity: Major. Scope: lines 257-268 (Verification Plan coverage)**
Style rationale: The section reads as verification of this plan, but its steps cover only the Python sealing core and a regression of the existing ward demo. Nothing checks what items 2-4 add:
- the delivery sample shows "Verified"
- the CTG SVG is rendered
- gap shading is present
- the decision-to-delivery marker matches the sealed OB5 value
- the EEG list is shown
- the second room loads with its pins
- the CSP beacon error no longer appears in the console

The unit-test parenthetical "(sealing core and obstetric module)" checks the Python code, not whether ledger-core.js matches it.

Action (CALIBRATE): either add one measurable check per item, or label the current steps "regression checks". Also state that "ward demo still Verified after extraction" is the check that ledger-core.js matches.

**F11. Severity: Major. Scope: lines 262-265 (pin check precondition)**
Style rationale: "expect ... pin 2 `data-state=fail`" cannot be observed after a plain load of `/`. `.room-pin` elements are created only when the room is built (room3d.js around line 168), after "Walk into the room" and the 4.7 MB download. Add the step "open the room" and use the exact selector `.room-pin[data-seq="2"]`.

**F12. Severity: Nit. Scope: lines 262-265 (inconsistent control references)**
Style rationale: `#edit-arrival` is named by id, but other targets are paraphrased. Use the ids:
- "status": `#hero-status`
- "press insider recompute": `#btn-insider`
- "restore": `#btn-restore`

**F13. Severity: Nit. Scope: lines 259-261 (unit-test command)**
Style rationale: "in `prod_engine/`" is relative to a repository the text does not name; testied-site has no `prod_engine/` or `tests/`. Use the absolute path /Volumes/Dionyas/RE/worldlabs_bci_rea/prod_engine. The inline code span also breaks across lines between `python -m` and `unittest`, which is risky to copy and paste. Put the command in a code block.

**F14. Severity: Nit. Scope: lines 262-267 (prerequisite and pass criterion)**
Style rationale:
- The in-browser checks and tools/capture.mjs need a local server at http://localhost:8788, which capture.mjs hard-codes. The plan does not say so. Add the README command `python3 -m http.server 8788 --bind 127.0.0.1 --directory public`.
- "with no horizontal overflow" has no pass criterion. capture.mjs prints `sw` (document scrollWidth) and `iw` (innerWidth). Action (CALIBRATE): require `sw ≤ iw` for all four captures, and expect hero status "Verified".

**F15. Severity: Nit. Scope: line 268**
Style rationale: `impeccable detect` is not introduced anywhere, and the paths it scans are not stated. Name the tool and its target, for example `public/`.

**F16. Severity: Nit. Scope: line 272**
Style rationale: "*Drafted with EGM*" uses an acronym the document never defines, and no reader decision depends on it. Action: DROP it, or expand it to "Elephant-Goldfish Model".

---

Outside the DetailedRange (for the Elephant): the Technical Plan file tree and data-flow diagram do not list `scripts/ledger-core.js`, `scripts/delivery.js`, `data/delivery-sample.json` or the second scene file. If F2(a) is chosen, "scripts/verifier.js classic script" in that section also becomes wrong.
