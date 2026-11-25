**What this proposes**

A static public website for Testied, with no backend, served as Cloudflare Workers static assets. Its job is to win the trust of hospital quality and patient-safety directors and hospital counsel by letting them check a sealed sample ledger in their own browser. The verifier recomputes each SHA-256 record digest, checks the `prev_hash` links, verifies the Ed25519 signatures and checks a signed checkpoint. A tamper panel shows that both a naive edit and an insider who recomputes the hashes get caught. An optional "walk into the room" 3D viewer (Spark + three.js showing a World Labs splat scene) puts pins on the scene whose colour follows the verification result. Other requirements: published prices, a CSP limited to `'self'`, English and Korean, and widths from 390 to 1440 px. The Detailed Implementation Plan (lines 223-272) adds the next increment:
- move the shared crypto helpers into `ledger-core.js`;
- add a delivery-room demo (`delivery.js`) that verifies a second sample ledger and draws CTG traces, monitoring gaps, the decision-to-delivery time and EEG outputs;
- replace the "Planned" delivery copy with that demo and add a second 3D room config;
- settle the conflict between the Cloudflare analytics beacon and the CSP.

**How the existing system works, per this document**

I infer the site is already live. It is plain files: two HTML pages with embedded JSON config blocks, one stylesheet, and a classic `verifier.js`. `verifier.js` fetches `sample-ledger.json` (4 records, a checkpoint, FreeTSA tokens and a demo public key). It rebuilds each header the same way the Python sealing core does (sorted keys, no spaces, prefixed with `RISCON-EVIDENCE-V3`) and verifies through WebCrypto Ed25519. It then fills in the hero card and check table, and broadcasts per-record results through a `tw:ledger` event and `window.__twLedger`. `room3d.js` loads only on request. It downloads the vendored libraries and the `.spz` file with a byte-counted progress bar, then imports them from the HTTP cache. It turns each pin's (u, v) into a view direction from a camera at the panorama origin and colours the pins from the event. RFC 3161 tokens are shown and offered for download, but the browser does not verify them. The Python sealing core and a tested obstetric module live in a separate `prod_engine` codebase.

---

**Findings**

1. **Major**: whole document; line 27 ("The proposed solution"), Open Questions (60-74), Future Improvements (217-218) versus the Detailed Implementation Plan.
   The document never says which parts are already built and deployed and which are proposed. Line 27 calls the page "proposed". The Open Questions describe live behaviour ("logs a console error on every page view"), and the Detailed Plan "Keeps" and "Modifies" existing files. The delivery-room demo is listed as a Future Improvement, yet it is exactly what the Detailed Plan builds now, and the Open Questions say it waits until "the sample finishes". The reader cannot tell what "In Review" covers: the existing architecture, the delivery increment, or both.

2. **Major**: lines 19-20, "edition 22 of SIMUL, a fully orchestrated company built by simul.risconlabs.com, and the site must say so."
   SIMUL, "edition 22" and "fully orchestrated company" are project terms with no definition and no link. The sentence also sets a requirement ("must say so") that never appears in the Goals, CUJs, Technical Plan, file plan or Verification Plan. Where it appears on the page, and how, is left unspecified.

3. **Major**: trust anchor. Lines 14-15 ("Ed25519 key held outside the ledger"), 85-86 ("the published key"), 157-158 ("trusted key comes from the JSON file and is also printed in the page copy"), 72-74 ("key fingerprint printed in the page copy").
   The key is said to be held outside the ledger, yet the verifier reads the trusted key from the same JSON file it verifies. "Published key" never says where it is published. The page copy prints either the key (line 158) or its fingerprint (line 73). "For comparison" does not say whether code or the visitor does the comparing. A reader cannot explain why a file whose records and key were both swapped would fail to verify. That is the central claim of the site.

4. **Major**: record and checkpoint format. Lines 38-39, 94-97, 152-158, and 231 (`keyOk`, checkpoint `{sigOk, match}`).
   Only the header keys are given. The document never says:
   - what the Ed25519 signature covers (the digest or the header);
   - whether a record stores its own hash, which "recomputing hashes … hashes and links pass" implies;
   - what a "checkpoint" contains;
   - what `match` compares;
   - what `keyOk` checks.

   Without these, CUJ 2's results cannot be derived from the text. Those results are: first only record 2 fails; after the insider recompute, signatures 2-4 and the checkpoint fail. The claim "matches the Python sealing core exactly" cannot be checked from the document either.

5. **Major**: external components with no definition or link. Lines 40, 66-68, 131-136, 149 and 219: World Labs "world" and "panorama", Spark (`SplatMesh({fileBytes})`, the `.spz` and `.rad` formats, "streaming LoD"), FreeTSA, `Pass.js`.
   The 3D architecture and the time-stamp source depend on these. None is described or linked, so the reader cannot tell what Spark is, what an `.spz` file holds, or why Spark needs `'wasm-unsafe-eval'` and data-URL workers.

6. **Major**: what the sample and the tamper test contain. Lines 35-39, 92-93, 130-131.
   The Goals say the visitor can change "any of three fields in the sample record". Only one field (nurse arrival) is ever named, and "the sample record" is singular although there are 4 records. What each of the 4 records represents (bed exit, call, arrival…?) is never stated. "Fail at the right record" has no definition.

7. **Major**: "real" versus "synthetic". Line 35 ("a real sealed record"), line 130 ("export of a real sealed chain") versus line 201 ("Sample data is synthetic").
   On a site whose premise is keeping measured facts apart from plans, this reads as a contradiction. The probable meaning is "synthetic events sealed by the real core", but the document never says so.

8. **Major**: Detailed Plan items 1-2 (lines 230-243) together with line 126.
   Item 1 says `verifier.js` gains "a second instance for `/data/delivery-sample.json`". Item 2 says `delivery.js` fetches and verifies that same file. Which one owns the delivery verification is unclear. `verifier.js` is described as a classic script, so it cannot statically import the ES module `ledger-core.js`. The plan does not say whether `verifier.js` becomes a module or uses dynamic `import()`. How the existing `verify(records)` relates to the new `verifyChain` is also not stated.

9. **Major**: Detailed Plan item 3 and the missing file entries (lines 66-67, 245-249).
   Showing a second 3D room needs changes to `room3d.js` (it currently loads `ward-room-100k.spz`) and a new scene asset. Neither appears in Target Files. "A second `#room-config` entry" conflicts with a single id-keyed JSON block; the document does not say whether the block becomes a list or a second element. `delivery-sample.json` is missing from the file tree, and its origin and export step are not given. The plan also never states that it depends on two unfinished inputs: the World Labs world is "still generating", and the sample is "being sealed".

10. **Major**: delivery-room vocabulary and its fit with the product claim. Lines 63-65, 217-218, 239-243, against lines 15-16.
    These are never defined: CTG, `fhr_bpm`, `uc`, `OB0_MONITORING_GAP` (a record type? a code?), `decision_to_delivery_min`, "external EEG outputs as sent" (sent to what?), and "the obstetric module" (part of the sealing core?). The document also never says which component computes the gap intervals and the decision-to-delivery minutes. Line 15 says Testied "never interprets clinical data", and these look like derived clinical values. The reader cannot reconcile the two statements.

11. **Major**: Detailed Plan item 4 (lines 253-255) against lines 45, 52 and 201.
    One option offered is to allow `static.cloudflareinsights.com`. That adds a third-party script and analytics, which the Goals, Non-Goals and NFRs already rule out. This item is an open decision, not a change someone can carry out. "Disable the zone's automatic beacon" assumes the reader knows where that setting lives and who has access to it.

12. **Major**: Verification Plan (lines 257-268).
    None of the checks covers the new work:
    - no regression check that `verifier.js` still behaves the same after the extraction to `ledger-core.js`;
    - no check of `delivery.js` rendering or of the delivery-sample verification;
    - no check of the second room.

    The unit tests run in `prod_engine/`, which sits outside this site's file tree and has no path given in this section. `tools/capture.mjs` does not appear in the tree. `impeccable detect` and `.impeccable/surfaces/…` (line 212) are tools that are never defined.

13. **Nit**: lines 68-69 and 103. The parts add up to 2.85 + 0.8 + 1.2 = 4.85 MB, but the stated total is 4.7 MB. The document does not say whether MB or MiB is meant.

14. **Nit**: line 87 and line 114. "TSA" is never expanded (time-stamp authority, by inference). "Seal chips" is described only in passing. "Lag" (for example "(+0.4 s)") is never defined. Presumably it is `recorded_time_ms − event_time_ms`, but that is not stated.

15. **Nit**: line 28 says "the user chose the category standard". Who "the user" is is unclear; line 176 says "the founder". "Elephant" (line 3) and "EGM" (line 272) are undefined.

16. **Nit**: CUJ "Given" clauses (lines 80-81, 102) and line 35. The document does not say what a visitor sees when the browser lacks Ed25519 in WebCrypto, or lacks WebGL2 or WebAssembly. It also does not say whether verification runs in the mobile browser in CUJ 4. "Within one screen" is vague.

17. **Nit**: line 87 against line 53. Seal chips show the TSA time beside a "Verified" status, but the browser does not verify the tokens. The document does not say how the page tells the visitor that time stamps are outside the in-browser check.

18. **Nit**: Technical Plan (lines 152-163, 127). Several smaller gaps:
    - the meanings of `stream_id`, `subject_id` and `record_type` are not given;
    - where the pins' (u, v) values come from (presumably `#room-config`) is not stated;
    - why `window.__twLedger` exists alongside the event (presumably for a late-loading `room3d.js`) is not stated;
    - whether the 2.1 MB Korean font loads on the English page is not stated.

19. **Nit**: lines 47-48 and 212. The price tiers "Care Ledger" and "Delivery Ledger" are named but their scope is not described. `PRODUCT.md` and `DESIGN.md` are listed with no path or description.

20. **Nit**: line 205. Rollout assumes Cloudflare account access and wrangler authentication without stating them.

No section was impossible to paraphrase, so there are no Blockers. Findings 3, 4 and 8 came closest: I could paraphrase those passages only by stating inferences the document does not make.
