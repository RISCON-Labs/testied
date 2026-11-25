Zoom-Out review (Mode: REVIEW) of `/Volumes/Dionyas/RE/testied-site/docs/designs/site_design.md`, lines 1–272.

**Context sufficiency: pass.** The Overview, Problem and Goals say clearly what the site is for and why: a company with no history has to let visitors verify the integrity claim themselves. The core verifier and tamper-test design addresses that root problem directly and simply: static files, no build step, one crypto path, a self-hosted CSP. A code search found no existing JS verifier anywhere under `/Volumes/Dionyas/RE`, so `verifier.js` is not a duplicate. The findings below are about the parts that move away from that core.

Note: `public/index.html` was modified at 22:27, after the doc (22:23), so the index.html references below are by section, not line number.

---

**1. Severity: Major**
**Affected scope:** Goals bullet 3, CUJ 3, Technical Plan ("Pins"), NFR Security, Open Questions ("Cold-load cost"), Future Improvements ("Smaller 3D payload"), Alternatives (none listed for this).
**Simplicity rationale:** The Gaussian-splat room is rendered from a camera that cannot move.
- In `room3d.js` the camera sits at the origin (`camera.position = look * -0.0001`) and orbits a target 1 cm ahead, with `enablePan = false` and `enableZoom = false`.
- Pins are not placed on splat geometry. They are panorama directions `(u, v)` pushed out to radius 2 (`direction()`).
- A splat world seen only by rotating from its capture point looks essentially the same as the equirectangular panorama it came from. The sidecar `ward-room.webp.json` confirms that panorama already exists ("Cropped from the generated equirectangular panorama").

So the illustration costs a lot for no gain in what it shows:
- About 4.7 MB of extra download (Spark 2.85 MB, three.js 0.8 MB, the 1.2 MB `.spz`).
- `'wasm-unsafe-eval'`, `worker-src blob: data:` and `connect-src blob: data:` added to a CSP that applies to `/*`, including the verifier page. Spark does `new Worker("data:text/javascript…")` and uses WebAssembly.
- Vendor files patched by hand: bare `three` imports are rewritten in Spark, OrbitControls and Pass.js, so they no longer match the upstream bytes.
- A custom download-then-import pipeline that relies on the HTTP cache.

This contradicts the doc's own reasoning in Alternative B, which rejects in-browser RFC 3161 checking as "a large new attack surface for a demo". It also strains Goal 5 ("without third-party scripts under a strict CSP"): self-hosted Spark is still third-party code, and `wasm-unsafe-eval` is a relaxation. Counsel reading closely will notice both.

Simpler path:
- Show the full World Labs panorama with a minimal equirectangular viewer, or as a fallback place the existing pins on the panorama image.
- Reuse the existing `direction(u, v)` mapping and pin and off-screen logic unchanged. Pin colours still follow `tw:ledger`.
- This removes the WASM and data-worker CSP exceptions and the patched vendor files. It also makes the "Cold-load cost" open question and the ".rad streaming LoD" future item unnecessary.

If the splat is kept on purpose, add it as an Alternative Considered with this trade-off spelled out. Also note that an inline import map can be allowed with a CSP `sha256-` hash, which would let vendor files stay byte-identical to the published packages. That weakens Alternative C's stated reason for rejection.

**2. Severity: Major**
**Affected scope:** Technical Plan ("The trusted key comes from the JSON file and is also printed in the page copy for comparison"), Open Questions ("Sample regeneration").
**Simplicity rationale:** The verifier trusts the key supplied by the file it is checking. `verify()` uses `ledger.trusted_public_key_hex`, the footer uses `ledger.trusted_key_fingerprint`, and `importKey` imports the key from the same JSON. This goes against PRODUCT.md principle 3, "Trust nothing the ledger says about itself: keys, time and checkpoints come from outside it." Anyone who replaces `sample-ledger.json` with a chain re-signed under a new key gets "Verified".

Meanwhile the key printed in the page copy (`8245cf25…4b41`, in both en and ko) is never checked by anything. That is why the "update by hand" open question is a silent hazard rather than a failure the page would show.

Structural fix with less code, not more:
- Put the trusted key in the page markup (for example in `#tw-strings` or a `data-` attribute next to the printed key) and have the verifier compare against that.
- The printed key becomes the one source the verifier actually uses.
- A forgotten update turns into a visible "Signed by an unknown key" (`S.whyKey`, currently unreachable from the UI).
- The delivery ledger uses the same demo key (`tools/make_delivery_sample.py`), so one page-level key covers both demos.

**3. Severity: Major**
**Affected scope:** The whole document: Status "In Review", Goals, CUJs, Open Questions, Future Improvements, Detailed Implementation Plan.
**Simplicity rationale:** The doc mixes an as-built record with a change proposal, and a new reader cannot tell what is approved.
- Overview through NFR describe the site that is already live (PRODUCT.md: live since 2026-11-09).
- The Detailed Implementation Plan proposes the delivery-room demo, which has no Goal and no CUJ.
- The same work appears in three states at once: an Open Question ("once the sample finishes"), a Future Improvement ("Delivery-room demo … and its own 3D room"), and the implementation plan.
- The data producer, `tools/make_delivery_sample.py`, already exists and is running now (`~/.riscon/testied/ledgers/delivery-sample.sqlite3` holds records 1–16). The doc does not mention it.

Fix, either way:
- (a) Keep this doc as the as-built design, and put the delivery demo in a short separate design with its own Goal, CUJ and verification.
- (b) Promote the delivery demo into Goals with a CUJ, and remove it from Future Improvements.

**4. Severity: Major**
**Affected scope:** Open Questions ("Delivery-room 3D scene… the same viewer should open it with its own pins"), Detailed Plan item 3 ("add a second `#room-config` entry"), Target Files (`room3d.js` is missing).
**Simplicity rationale:** As written, the second room cannot work, and it is likely not needed.
- A second `#room-config` would duplicate an element id.
- `room3d.js` is a page singleton: one `getElementById("room-config")`, one dialog, one `started` flag, and module-level `ledgerRows`. Yet it is not listed as a file to modify.
- The `tw:ledger` event and `window.__twLedger` carry rows keyed only by `seq`, with no ledger identity.
- The delivery chain also starts at seq 1 (confirmed: `OB-CASE:OB-SAMPLE-0001`, seq 1–16). So delivery pins 1–4 would take their colour from care records 1–4, and the second ledger would overwrite `__twLedger`.
- The delivery case spans two rooms (`LDR-2` and `OR-1` in the generator), so one world cannot hold its pins anyway.

YAGNI recommendation: drop the second 3D room. The delivery proof is the 2D trace, the sealed gap and the decision-to-delivery marker. If it is kept:
- Add a ledger id to the event detail.
- Select the room config through a `data-` attribute on the open button.
- Move the language-neutral room data (spz path, byte sizes, vendor list, pin `u/v`) out of the inline JSON that is currently duplicated in `index.html` and `ko/index.html`. A diff shows that only the strings and labels differ between the two.

**5. Severity: Major**
**Affected scope:** Goals bullet 4 ("Every number… measured with a date"), Detailed Plan item 3, Verification Plan ("Unit Tests").
**Simplicity rationale:** Printed measurements are not tied to the step that measures them.
- "17 of 17" appears in the hero "Measured" strip and in the status table, in both languages, and in PRODUCT.md.
- `prod_engine/tests/test_evidence_seal.py` now defines 21 `test_` methods and `test_obstetric_evidence.py` defines 6, so the printed figure cannot be confirmed from the current tree.
- The Verification Plan runs both test suites, but no plan step updates the printed count or date.
- Item 3 replaces the delivery copy but does not mention changing the status-table row "Delivery-room records: Planned".

On a site whose main claim is measured-versus-planned honesty, the plan should list these rows as targets, and they should be refreshed from the test-run output rather than typed in by hand.

**6. Severity: Nit**
**Affected scope:** Open Questions ("Cloudflare beacon"), Detailed Plan item 4 (`_headers`).
**Simplicity rationale:** The doc has already decided this. The Non-Goals say no analytics, and Goal 5 says no third-party scripts. The fix belongs at the source: turn off Cloudflare Web Analytics automatic injection for the hostname. It is not a `_headers` change. Drop the "allow `static.cloudflareinsights.com`" branch and remove `_headers` from Target Files.

**7. Severity: Nit**
**Affected scope:** Detailed Plan items 1–2 (`ledger-core.js`, `delivery.js`).
**Simplicity rationale:** Extracting the crypto core is the right reuse move, since there is nothing to reuse elsewhere. But the plan names helpers (`canon`, `recordDigest`, `importKey`, `verifyChain`) instead of the interface.
- Specify one boundary: a pure function taking the ledger JSON and the trusted key and returning per-record results plus the checkpoint result, with no module state. Today `verify()` reads the module-level `ledger`, `edKey` and `edSupported`.
- State the load-model change. `verifier.js` is a classic deferred IIFE and must become `type="module"` (or use `import()`) to consume an ES module.
- "Add a second instance" is ambiguous next to item 2, where `delivery.js` does its own verification.
- `delivery.js` should reuse the existing status pill, seal chip and checks-table components from DESIGN.md, so that only the CTG chart is new UI.

**8. Severity: Nit**
**Affected scope:** Technical Plan, "Pins" paragraph.
**Simplicity rationale:** "Orbits a target 1 cm ahead" and the off-screen edge projection are code-level details that already sit in `room3d.js` comments. Keep the canonical-header contract paragraph, since that is the interop contract with the Python core. Move the camera mechanics out of the architecture section.

**9. Severity: Nit**
**Affected scope:** Verification Plan, NFR Performance.
**Simplicity rationale:**
- The "In-browser checks" have no runner. `tools/capture.mjs` already drives Chrome over CDP and reads `#hero-status`, so the tamper steps can be scripted there with no new tooling.
- Once `ledger-core.js` is an ES module, it can run in Node against both exported JSON files and be compared with their own `verification_at_export` blocks (written by the Python verifier). That gives a headless JS/Python conformance check, which is what the doc's "matches the Python sealing core exactly" claim actually needs.
- NFR "~40 KB JSON" will be out of date. The delivery export works out to roughly 200 KB: about 27 records at about 6 KB of base64 TSA token each, plus the CTG arrays. Say whether it loads eagerly or when the delivery section is reached. No optimisation beyond that is needed.

---

**Summary for the Elephant:** The core verifier and tamper design meets the standard. The four Major findings are:
- **3D room cost and CSP (#1):** a fixed-position splat viewer that is effectively a panorama, with heavy cost and CSP relaxations on the security-critical page.
- **Self-supplied trusted key (#2):** the verifier trusts a key from the file it checks, against PRODUCT.md principle 3.
- **Mixed scope (#3, #4):** as-built and proposal are mixed, and the second-room plan cannot work as written.
- **Measured figures (#5):** the printed numbers are disconnected from the step that measures them.

Fixing #1, #2 and #4 removes code, CSP exceptions and two Open Questions rather than adding anything.
