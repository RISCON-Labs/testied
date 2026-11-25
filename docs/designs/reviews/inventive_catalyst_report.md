**Inventive Catalyst Goldfish: REVIEW of `/Volumes/Dionyas/RE/testied-site/docs/designs/site_design.md` (lines 1-272)**

**Zoom-out §0, context check: passes.** The objective is clear: let a visitor with no reason to trust the company verify a real sealed record in their own browser, with measured facts kept apart from plans.

**Step 0, does a real contradiction exist: yes.** Several trade-offs are accepted as unavoidable when a pattern removes them. The findings are below, ordered by severity.

---

### 1. Severity: Major
**Affected Scope:** Non-Goals (RFC 3161 bullet); Alternatives Considered, Alternative B; CUJ 2; `verifier.js` `verify()`, hero seal chip and token cell.

**False Compromise:** The doc treats token verification as all or nothing. Either the browser does full CMS and certificate-chain validation, or it does nothing. This has three effects:
- Of the three pillars named in the Overview (hash chain, Ed25519 signature, independent time stamp), the time stamp is the only one that never takes part in a visible check.
- The chip text "TSA hh:mm:ss" and the cell text "FreeTSA … (+0.2 s)" come from the JSON's own `tsa_gen_time_ms` column. That is the ledger's self-report, which contradicts PRODUCT.md principle 3 ("Trust nothing the ledger says about itself: keys, time…").
- In CUJ 2, after "Recompute hashes as an insider would", the time-stamp column does not change, even though the tokens no longer match records 2-4. The `verdictInsider` string says the late time stamps reveal the rewrite, but the demo never shows it.

**Measured:** In all four record tokens in `sample-ledger.json`:
- The 32-byte `record_hash` sits at byte offset 100.
- It directly follows the fixed DER messageImprint prefix `3031300d060960864801650304020105000420` (SHA-256).
- The token's GeneralizedTime genTime (for example `20261109123453Z`) matches `tsa_gen_time_ms` to the second.
- The checkpoint token holds the checkpoint digest (SHA-256 of the canonical body) at the same offset.

**Proposed Resolution:** Split token checking into two parts (Segmentation).
- **(a) Binding: "this token names this exact hash at this time".** Check this in the browser with a bounded DER walk to TSTInfo's messageImprint and genTime. The chip's time should be read from the token, not from the column.
- **(b) Trust: the CMS signature and the chain to the FreeTSA root.** Leave this with OpenSSL offline, as now.

After this change, the insider recompute also fails a third, independent column ("token is for a different record") for records 2-4 (Blessing in Disguise). The same approach applies to the delivery sample. `decision_to_delivery_min` is a derived value sealed in the delivery payload (`obstetric_evidence_service.py:177`). The browser should recompute it from the sealed decision and delivery event times and show that the two agree, rather than display it as a bare claim.

**Secondary Liabilities:**
- A partial check can be mistaken for full TSA validation. The label must say "names this record; signature: check with OpenSSL".
- The browser is still parsing untrusted DER. Keep it bounded and length-checked, with no certificate logic. A simple prefix search is weaker than a proper TSTInfo walk.
- The SHA-256 imprint becomes part of the verifier's contract. If the TSA changes algorithm, show "not checked" (neutral grey), not "fails".

### 2. Severity: Major
**Affected Scope:** Technical Plan ("The trusted key comes from the JSON file and is also printed in the page copy for comparison"); Open Questions, Sample regeneration; `verifier.js` `importKey()` and `verify()`.

**False Compromise:** The doc accepts a choice between two weak anchors:
- **The key inside the JSON.** It stays in sync automatically, but it vouches for itself: `verify()` trusts `trusted_public_key_hex` from the same file it is checking.
- **The key printed in the page.** It is independent, but nothing checks it and it has to be updated by hand.

The printed copy is also truncated: `8245cf25…4b41` and fingerprint `00793eba…e844`, about 48 visible bits each, in two pages. As a result, a substituted JSON with its own key and re-signed records shows "Verified". A regenerated key leaves stale copy on the page with no warning.

**Proposed Resolution:** Have the generators write a pinned key into the pages ahead of time, and turn any mismatch into a visible failure (Preliminary Action plus Blessing in Disguise).
- `tools/make_sample_ledger.py` and `make_delivery_sample.py` already reuse the same demo key. They should also write a pinned trust block, for example `#tw-trust` holding the full key hex and fingerprint, into both pages, separate from the data file.
- The verifier imports only the pinned key. The JSON's key becomes a claim to compare against it.
- A mismatch goes through the existing `keyOk`/`whyKey` path ("Signed by an unknown key").
- The page shows the full key from the same block, in a scrolling code block per DESIGN.md.
- One anchor covers both ledgers.
- Optional: a fourth tamper control, "swap in another key", demonstrates key substitution through the same path.

**Secondary Liabilities:**
- The generator tools now write HTML in two pages, which couples them to the markup.
- The anchor is still on the same origin as the data. It guards against data-file drift and key substitution inside the file, not against a compromised origin. Truly separate publication needs a second origin (risconlabs.com, or the SIMUL editions list), and the copy must not claim more than this.
- When the key rotates, HTML and JSON must ship together. A Workers deploy is atomic per version, so this is manageable.

### 3. Severity: Major
**Affected Scope:** Open Questions, Delivery-room 3D scene; Data flow; Detailed Implementation Plan §1 and §3; Target Files list.

**False Compromise:** The plan treats "the same viewer should open it with its own pins" as simple reuse. The current contract is built for one ledger and one room:
- The `tw:ledger` event carries `{rows}` with no ledger identity, and `window.__twLedger` is a single global.
- `room3d.js` matches pins by `seq` alone, and both ledgers start at seq 1.
- `room3d.js` reads a single `getElementById("room-config")`, uses one dialog, and keeps module-level `started`, `resume` and `pause`.
- `verify()` reads module-level `ledger` and `edKey`, and `importKey()` changes `edSupported` as a side effect.

Plan §3 says "add a second `#room-config` entry". That either duplicates an id or requires restructuring `room3d.js`, and `room3d.js` is missing from Target Files. Left as is, verifying the delivery ledger will recolour the ward pins (seq collision), or the viewer will end up copy-pasted.

A smaller point: `verifier.js` is a classic script. To use the ES module `ledger-core.js`, it must become `type="module"` or use dynamic `import()`. Both work under `script-src 'self'`.

**Proposed Resolution:** Split the code into independent units and pass results through a keyed event (Segmentation plus Intermediary).
- **(a)** Make `ledger-core.js` pure: `verifyChain(records, checkpoint, trustedKey)` returns rows, checkpoint and `edSupported`, with no DOM access and no globals.
- **(b)** Key the event by ledger: `tw:ledger {ledger:"ward"|"delivery", rows}`. Replace the global with `__twLedger[ledger]` so late subscribers can still catch up.
- **(c)** Drive the viewer from config: `data-open-room="delivery"` maps to `#room-config-delivery`, and each pin carries `ledger` plus `seq`.
- **(d)** Keep one WebGLRenderer and SparkRenderer in the dialog. When switching rooms, dispose of the old SplatMesh and load the new one, rather than running two live WebGL contexts.

Also add `room3d.js` to Target Files. Add a verification step: altering the ward sample leaves the delivery pins unchanged, and the reverse.

**Secondary Liabilities:**
- More indirection, and more config in both pages.
- SplatMesh and GPU disposal becomes code to maintain.
- Switching rooms re-decodes the splat. `/scene/*` has no explicit Cache-Control in `_headers`, so reuse relies on revalidation.

### 4. Severity: Major
**Affected Scope:** Goals ("Every number on the page is either measured with a date or labelled planned"); "No build step"; Open Questions, Delivery-room section and Sample regeneration; Verification Plan.

**False Compromise:** "No build step" is read as meaning every measured fact and every language-neutral config value must be hand-typed in two HTML files. It is already drifting:
- **Test count:** Both pages print "17 of 17" integrity tests (dated 9 Nov). `prod_engine/tests/test_evidence_seal.py` now defines 21 `def test_` methods and `test_obstetric_evidence.py` defines 6. Unless some of these are deliberately excluded from the integrity count, the page is out of date. The Verification Plan runs the larger suite, but nothing carries the result to the page.
- **Delivery status:** The delivery section and the ledger table row still say "Planned". The doc flags this itself.
- **Key copy:** see finding 2.
- **Room config:** `#room-config` repeats vendor byte counts, the splat size and pin u/v in both the English and Korean pages. I checked: they currently match each other and the real file sizes, but only because someone kept them in step by hand.

**Proposed Resolution:** Pull the facts into one generated file and add a self-check before deploy, so the served site still has no build step (Extraction plus Self-Service).
- The generator tools and the test run write one `facts.json`: test counts, date and pass state, the key, sample status, and vendor and splat byte sizes.
- A small check tool runs before `wrangler deploy`. It confirms that both pages' figures, the key copy and the numeric `room-config` fields match `facts.json` and the real file sizes, and fails otherwise.
- The language-neutral room config can move to one shared JSON that `room3d.js` fetches when the room opens. The pages then keep only their own strings.

**Secondary Liabilities:**
- One more tool, which only helps if it is run. There is no CI here, so the deploy step in the README is the gate.
- Injecting hero facts at runtime would break the first paint without JavaScript. Those facts should be checked before deploy, not injected.
- One small extra fetch when the room opens.

### 5. Severity: Major
**Affected Scope:** Technical Plan ("Verification matches the Python sealing core exactly"); Verification Plan; Plan §1 `ledger-core.js`.

**False Compromise:** Because the site is static, the plan implicitly accepts that the JavaScript verifier can only be tested by loading the page.
- Automated tests cover Python only. Tamper behaviour in the browser is checked by hand, and `capture.mjs` reads only `#hero-status`.
- "Exactly" rests on two hand-written canonicalisers: JS `canon()` and Python `json.dumps(sort_keys, separators, ensure_ascii=False)`.
- Known ways they could diverge: float formatting (`4.0` vs `4`, `1e+16`) and key sorting (UTF-16 code unit vs code point). Neither can trigger today, because only the integer, ASCII header is canonicalised. Nothing guards against them as the delivery ledger adds record types.

**Proposed Resolution:** Have Python export test vectors once, and let the JavaScript check itself against them (Preliminary Action plus Self-Service).
- The planned extraction makes `ledger-core.js` free of the DOM, so it runs unchanged under Node's WebCrypto, which supports Ed25519.
- The Python core exports golden vectors once per format version: a valid chain, each tamper class (payload edit, insider recompute, foreign key, checkpoint mismatch, token imprint mismatch from finding 1), and edge-case header values.
- `node --test` runs `ledger-core.js` against them next to the Python unittest. The in-browser checks then only need to cover wiring.

**Secondary Liabilities:**
- Vectors must be regenerated whenever the format changes; tie them to `RISCON-EVIDENCE-V3`.
- A minimum Node version is needed for Ed25519 in WebCrypto.
- A second test runner in a repo with no CI.

### 6. Severity: Nit
**Affected Scope:** CUJ 3; Open Questions, Cold-load cost; `room3d.js` `start()`.

**False Compromise:** The doc accepts 4.7 MB and "several seconds" as the price of the room. CUJ 3 also does not define what happens when the browser lacks WebGL2 or WebAssembly.
- `start()` downloads all 4.7 MB before `new THREE.WebGLRenderer` can fail.
- It then shows "This browser could not open the 3D room." for both capability failures and network failures, with no retry.

**Measured:** 4.7 MB is the uncompressed count. With `gzip -9`, the same set comes to about 2.4 MB: Spark shrinks from 2.85 to 0.98 MB, and the .spz is already compressed at 1.23 MB. If Cloudflare serves the JS compressed (check the `content-encoding` header), the real download is about half the stated figure. The progress bar stays correct either way, because it counts uncompressed bytes.

**Proposed Resolution:**
- **Do the cheap work first (Preliminary Action):**
  - Check for WebGL2 and WebAssembly before downloading anything.
  - Start the download on intent (pointerenter, focus or pointerdown on "Walk into the room") rather than on click.
- **Show a panorama while the splat loads, and keep it as the fallback (Beforehand Cushioning):**
  - The camera already sits at the panorama origin, and the pins already use panorama (u, v) coordinates.
  - So the equirectangular panorama can appear immediately as a draggable flat pan, with the same pins in their live colours. The hero image is already a crop of it.
  - When `room.initialized` resolves, cross-fade to the splat.
  - The same view is the fallback when WebGL2 or WebAssembly is missing.
- **Handle the two failures differently:** offer a retry for a network failure; stay on the panorama for a capability failure.

**Secondary Liabilities:**
- One more image asset to load.
- A second rendering path whose pin layout must stay in step with the 3D one.
- A visible switch at the cross-fade.
- Starting the download on hover wastes bandwidth when the visitor never opens the room.
- A flat pan distorts away from the horizon. The pins sit at v 0.56-0.68, close to it.

### 7. Severity: Nit
**Affected Scope:** Open Questions, Cloudflare beacon; Plan §4 `_headers`.

**False Compromise:** The doc frames this as a choice between allowing and blocking the beacon. The Non-Goals ("no analytics") and Goals ("no third-party scripts") already decide it. The fix is also put in the wrong layer: the script is injected at the zone level (Web Analytics automatic setup), so changing `_headers` can only keep blocking it, and the console error stays.

**Proposed Resolution:** Fix it at the source (Extraction).
- Turn off automatic Web Analytics injection for the zone.
- Leave the CSP as it is, and drop `_headers` from the list of files to modify.
- Record the setting in the README's deploy notes.

This is a change to Cloudflare account settings, made outside the repo.

**Secondary Liabilities:** The setting lives in the dashboard and is not versioned, so it can drift if the zone changes. Cloudflare's free real-user metrics are lost, which is consistent with the no-analytics non-goal.

### 8. Severity: Nit
**Affected Scope:** Technical Plan, the `vendor/` tree ("bare three imports rewritten"); Alternative C; `_headers` `/vendor/*` marked `immutable`.

**False Compromise:** Alternative C ties "import map" to "CDN", so rejecting the CDN also rejected the import map. The workaround patches import paths inside minified third-party files: Spark, `OrbitControls.js` and `Pass.js` now import `/vendor/three.module.min.js`. These files are served `immutable` under unversioned names. If any of them is upgraded in place (for example for the planned streaming LoD), returning visitors can keep a year-old cached `three.core.js` next to a new Spark. That version mismatch cannot be purged.

**Proposed Resolution:** Use versioned paths and one import map as the single point of indirection (Intermediary).
- Serve the files unmodified under versioned paths, for example `/vendor/three@0.187.0/…` and `/vendor/spark@2.4.0/…`.
- Map `three` once, in an inline import map allowed by a CSP hash source (`script-src 'self' 'sha256-…' 'wasm-unsafe-eval'`).
- `immutable` is then safe, because file names change whenever their content does.
- If inline scripts must stay banned outright, at least version the directory names.

**Secondary Liabilities:**
- The CSP hash must be recomputed whenever the map text changes. Using the same map in both pages keeps it to one hash.
- The "no inline scripts" requirement gains one explicit exception, which `impeccable detect` may flag.
- The import map must appear before any module script.

---

**Checked and found balanced, so no finding:**
- **Published pricing (Alternative A):** a deliberate trust choice by 대표님, not a contradiction.
- **`'wasm-unsafe-eval'` and `worker-src blob: data:`:** fixed requirements of Spark, not compromises.
- **Browsers without Ed25519:** the page already degrades to an amber "Partly checked" instead of failing.
- **Downloading for progress, then importing:** fetching for the progress bar and then importing from the HTTP cache is sound, given `/vendor/*` is served `immutable`.

**Files consulted:**
- `/Volumes/Dionyas/RE/testied-site/public/scripts/verifier.js`
- `/Volumes/Dionyas/RE/testied-site/public/scripts/room3d.js`
- `/Volumes/Dionyas/RE/testied-site/public/index.html` and `/Volumes/Dionyas/RE/testied-site/public/ko/index.html`
- `/Volumes/Dionyas/RE/testied-site/public/_headers`
- `/Volumes/Dionyas/RE/testied-site/public/data/sample-ledger.json`
- `/Volumes/Dionyas/RE/testied-site/tools/make_sample_ledger.py` and `/Volumes/Dionyas/RE/testied-site/tools/make_delivery_sample.py`
- `/Volumes/Dionyas/RE/worldlabs_bci_rea/prod_engine/obstetric_evidence_service.py`
- `/Volumes/Dionyas/RE/worldlabs_bci_rea/prod_engine/tests/`

No files were modified.
