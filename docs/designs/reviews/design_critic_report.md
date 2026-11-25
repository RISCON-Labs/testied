**Design Critic Goldfish: REVIEW**
Target: /Volumes/Dionyas/RE/testied-site/docs/designs/site_design.md, lines 1–222. Standard: feature-spec-standard.md.

**Verdict: not approvable as written.** 3 Blockers, 7 Majors, 8 Nits.

**Coverage against the standard**
- **Problem statement:** present (L22–31).
- **Goals and Non-Goals:** present (L33–58). The goals have no measurable budgets.
- **Architecture:** present (L116–167).
- **Alternatives:** present, but they break the Alternatives Rule and leave out the choices that carry the most risk.
- **Risks & Mitigations:** absent.

---

**B1. Severity: Blocker**
**Scope:** the whole range; Open Questions L60–74; NFR L196–206.
**Finding & Recommendation:** The standard requires failure modes, security implications, scalability limits and their mitigations. The doc has no such section. The Open Questions list five issues with no mitigation, detection method or owner. The NFRs only describe the current setup.
Add a Risks & Mitigations section. For each risk, give how it is detected (test, capture or script) and how it is mitigated. Cover at least:
- the trust-anchor problem (B2) and the unverified time-stamp display (B3);
- Ed25519 support in the browser (M4);
- 3D cold load and capability failure (M2);
- year-long caching of unversioned vendor files across upgrades and rollbacks (M3);
- the Korean font weight (M6);
- the Cloudflare beacon;
- values copied by hand into two pages: key, fingerprint, vendor byte counts;
- accessibility regressions.

**B2. Severity: Blocker**
**Scope:** L83–87, L152–158 ("The trusted key comes from the JSON file…"), L72–74; verifier.js L79, L91–96, L152; evidence_seal.py docstring L5–6 and verify() L492–494; PRODUCT.md Product Principle 3.
**Finding & Recommendation:** The browser takes all its trust anchors from the file it is verifying. `const trusted = ledger.trusted_public_key_hex`, and the checkpoint and TSA times also come from /data/sample-ledger.json.
- The sealing core refuses exactly this: "Pass the trusted public keys; keys stored in the ledger are never trusted."
- PRODUCT.md Principle 3 says "keys, time and checkpoints come from outside it."
- Any internally consistent substitute JSON signed with a different key would show "Verified".
- The key printed in the page copy is not used by the code. It is truncated (8+4 hex characters), duplicated in two HTML files, and kept in sync by hand.
- The hero footer prints the JSON field `trusted_key_fingerprint`, not a fingerprint computed from the key actually used. Today they agree: I checked that SHA-256 of the key is 00793eba…. Nothing enforces it.
- So "matches the Python sealing core exactly" holds for how the digest is built, not for the trust model.

Recommendations:
- (a) Put the full expected key or fingerprint in #tw-strings. Have verifier.js compute SHA-256 of the key and compare. A mismatch gets its own "Unknown key" fail state and never shows "Verified". This also settles the "Sample regeneration" Open Question: drift becomes a visible failure the in-browser check catches.
- (b) Publish the fingerprint at a second location controlled separately from this site, for example a .well-known path on risconlabs.com or a DNS TXT record. Print it in full in the offline-verification steps.
- (c) Serve the checkpoint as its own file, labelled as the copy held by outside parties.
- (d) State in the doc what the browser check proves: the chain is internally consistent and signed by the published key. State what it does not prove: that the publisher did not fabricate the sample, or that a key holder did not rewrite inside the stamp-lag window before a checkpoint left (the known limit in PRODUCT.md).
- (e) Add a CUJ for "ledger signed by an unknown key".

**B3. Severity: Blocker**
**Scope:** Non-Goal L53–54; Goal 4 L43–44; CUJ 1 L83–87 ("seal chips showing TSA time"); visual system L165–166 ("teal only for verified"); index.html L48; ko/index.html L63; verifier.js L118, L144; room3d.js L33.
**Finding & Recommendation:** Time-stamp data the browser never checks is shown as verified.
- The Non-Goal says the browser does not verify RFC 3161 tokens.
- But CUJ 1 puts `tsa_gen_time_ms` inside the teal "verified" chip. That value is a plain JSON field, not read from the token.
- The 3D pins print "Sealed · ⟨TSA time⟩".
- The live hero copy says: "Its hashes, signatures and FreeTSA time stamps are real, and your browser is checking them now." The Korean page says the same. Under the doc's own Non-Goal this sentence is false, on a page aimed at hospital counsel.
- The insider path can't show the failure its own copy promises ("the late time stamps still show it"). After "Recompute hashes", records 2–4 have new hashes while their tokens still certify the old ones, and the time-stamp column stays neutral.
- The tamper table is honest: its TSA cells are greyed out. The hero card and the pins are not.

Recommendations:
- (1) Add a rule to the visual system: only values the browser checked go in teal. TSA time is shown neutrally as "claimed by token, check offline".
- (2) Correct the hero copy on both pages so it names exactly what the browser checks.
- (3) Evaluate a middle option between doing nothing and Alt B. A parse-only DER walk of the token reads TSTInfo messageImprint and genTime, about 100–150 lines, with no CMS signature or X.509 chain check. The page could then bind the displayed time to the token. The time-stamp column would fail when the imprint differs from record_hash (the insider case), matching the core's "issued for a different record hash" error. OpenSSL keeps the signature and chain check.

**M1. Severity: Major**
**Scope:** L152–158; verifier.js L78–98; evidence_seal.py L486–616.
**Finding & Recommendation:** "Matches exactly" overstates parity with the Python core.
- The browser leaves out four of the core's checks: seq continuity, the ingestion-lag (backdating) check, the stamp-lag check, and case-insensitive key matching.
- Record 3 has a TSA genTime 163 ms before recorded_time_ms. That is inside the core's ±120 s clock-skew tolerance, but the page shows "(−0.2 s)" with no explanation. A counsel reader will ask why the stamp predates the record.
- `canon()` matches Python's `canonical_json` only for ASCII keys, safe integers and strings. JS sorts keys by UTF-16 units, formats floats differently, and has no allow_nan=False. It is correct for today's header and checkpoint body, but the doc states it without limits and the later plan reuses it.

Replace "exactly" with a parity table: check → browser / core / offline. Either add the seq and lag checks to the browser (cheap; ship the core's thresholds in the JSON) or label them "offline only". State where canon() is valid. Generate golden test vectors from the Python core, including tampered cases, and assert them in the browser checks, so parity is tested by machine.

**M2. Severity: Major**
**Scope:** Goal 3 L40–42; L68–69; CUJ 3 L99–107; L141–150; L160–163; CSP L198–201; L215–219; room3d.js L109–133, L156–167.
**Finding & Recommendation:** The 3D room pays for Gaussian splats but only works like a panorama, and nothing checks the device can run it before downloading.
- Pan and zoom are off and the camera is pinned at the origin, so the view only rotates. Optically that is the same as the equirectangular panorama the world was generated from, and the pins are already placed in panorama (u, v) coordinates.
- For that, the design pays:
  - 4,939,238 decoded bytes;
  - Spark's WebAssembly and its workers started from data: URLs;
  - a WebGL2 requirement;
  - a site-wide CSP loosening ('wasm-unsafe-eval', worker-src blob:/data:) that also applies to the verifier.
- 100k splats will likely look softer than the source panorama.
- "Walk into the room" promises movement the controls don't allow.
- WebGL2 is first probed when the renderer is created, after the full download. Unsupported devices, and phones on metered data, download about 5 MB just to see the failure message.
- If an import fails after a successful download, `started` stays true and `resume` stays null, so pressing the button again does nothing.

Add "equirectangular panorama viewer with the same pins and the same tw:ledger hook" as an evaluated alternative, with numbers. Either adopt it, which removes Spark, WebAssembly and data: workers from the CSP, or justify splats by allowing limited movement. Either way:
- feature-detect WebGL2 and WebAssembly before enabling the button;
- make every failure path retryable;
- measure a cold open on a throttled profile and record it with a date. Goal 4 applies to the doc's own "several seconds".

**M3. Severity: Major**
**Scope:** L118–139 (vendor/, fonts/); Alt C L186–192; rollback L205–206; L219; _headers `/vendor/*` and `/fonts/*` set to `max-age=31536000, immutable`.
**Finding & Recommendation:** Vendor files are cached for a year as immutable under names with no version, which undermines rollback and the planned Spark upgrade.
- Names like `/vendor/three.module.min.js` carry no version or hash, and Spark's imports were hand-rewritten to those absolute paths.
- Upgrading three.js or Spark (the `.rad` improvement needs it), or rolling back a deploy, can leave returning visitors on mixed versions for up to a year. Cloudflare's version rollback cannot reach browser caches.
- File sizes are hard-coded in both pages' #room-config.
- Where the files came from is not recorded. The three.js files are jsDelivr's on-the-fly minified builds; their header warns against SRI. The Spark file has no version string, so "Spark 2.4.0" can't be confirmed from the file itself.

Put versions in the paths (/vendor/three@0.187.0/…) or fingerprint the names. Add a vendor manifest listing source URL, version, SHA-256 and size. Add a pre-deploy check script that validates the manifest, both byte-count blocks and the rewritten imports; this keeps "no build step". Keep `immutable` only on fingerprinted paths.

**M4. Severity: Major**
**Scope:** Goal 1 L35–36; CUJ 1 Given L80–81; L157; L165–167; verifier.js L60–76, L130, L136.
**Finding & Recommendation:** Verification depends on Ed25519 in WebCrypto, with no stated browser target and no fallback in the doc.
- Chromium enabled it by default only in 2025 (v137). Managed hospital desktops, the main audience, often lag behind.
- The degraded path isn't in the doc. The code shows "Partly checked" in amber with a check-mark icon, but the visual system reserves amber for planned items.
- If WebCrypto throws during verify, the code returns `false` and shows it as tampering.

State the browser support matrix. Evaluate a self-hosted, audited pure-JS Ed25519 verifier (for example noble-ed25519, a few KB, works under the CSP), used only when importKey fails. Add a CUJ for the fallback. Define the warn state's colour and icon. Show exceptions as "not checked", never as "fails".

**M5. Severity: Major**
**Scope:** L28–29; L169–192.
**Finding & Recommendation:** The Alternatives section fails the standard and skips the decisions that carry the most risk.
- Alt A is rejected with "Rejected by the founder: prices are a trust device." That is an attribution with no linked decision record, which the rule forbids. Its own concrete cons (needs a backend, personal-data handling) aren't used as the reason.
- L28–29 attributes the visual direction to "the user" the same way.
- Alt C's premise is inaccurate: an inline import map can be allowed under the CSP with a hash source. The real reason is third-party origins and supply chain.
- These risk-carrying decisions have no alternatives at all: panorama vs splat (M2), where the trust anchor comes from (B2), parse-only TSA binding (B3), WebCrypto-only vs a JS fallback (M4), full vs subset Korean font (M6).

Restate A's rejection on its technical and scope trade-offs, and cite the dated pricing decision in PRODUCT.md. Correct C's rationale. Add the five missing alternatives, with numbers.

**M6. Severity: Major**
**Scope:** L45–46; L202–204; ko/index.html L10; the Pretendard @font-face in site.css.
**Finding & Recommendation:** The Korean page preloads a 2 MB font, and the doc sets no performance budget.
- /ko/ preloads PretendardVariable.woff2: 2,057,688 bytes, not subset, no unicode-range.
- That download competes with sample-ledger.json and verifier.js. On the first-market language at 390 px, it delays the moment the page shows "Verified" (Goal 1), and font-display: swap adds a visible re-layout when the font arrives.
- The NFR lists file sizes but no budget, so nothing fails if this gets worse.

Subset Pretendard to the glyphs the static Korean copy uses, with a fallback stack for typed input, or use the split unicode-range version. Drop the preload, or preload only the subset. Add budgets per language, for example time to "Verified" and LCP at 390 px on a throttled profile, and check them in the capture run.

**M7. Severity: Major**
**Scope:** L33–58; L196–206; the Accessibility section of PRODUCT.md; index.html L57, L184; verifier.js L243–266; room3d.js L199–205.
**Finding & Recommendation:** There is no accessibility contract, though PRODUCT.md requires WCAG 2.2 AA, keyboard operation, and screen-reader announcement of results.
- #hero-status (role=status) and #verdict (aria-live) both re-render on every keystroke, so a screen reader gets two announcements per character typed.
- Looking around the room is drag-only. WCAG 2.5.7 requires a single-pointer alternative; the pin buttons only partly provide one.
- The room's JS turn animation ignores prefers-reduced-motion. The CSS animations are correctly gated.
- The doc says "one authored motion", but there are two.

Add an accessibility NFR covering:
- WCAG 2.2 AA;
- a keyboard path for both the tamper test and the room;
- one debounced announcement per re-check;
- reduced-motion behaviour for both motions;
- focus handling in the dialog.

Add a CUJ for a screen-reader user.

---

**Nits**
- **N1 (L198–201, _headers):** There is no Strict-Transport-Security, COOP or CORP header, yet the whole trust chain is same-origin content over TLS. State whether HSTS is set at the zone, or add it.
- **N2 (L52, L70–71, L201):** Settle the beacon in the doc: turn off the zone's automatic Web Analytics injection and keep script-src 'self'. Allowing static.cloudflareinsights.com would contradict the no-analytics Non-Goal.
- **N3 (L53–54, L183–184):** The page's OpenSSL command leaves out `-attime`, which the core uses, and depends on freetsa.org for the root certificate. Mirror the root on the site with its SHA-256 fingerprint. Say FreeTSA is the demo TSA and that the production TSA is decided separately.
- **N4 (L62–67):** The core handles TSA outages and `tsa_error`, but the current renderer shows a null `tsa_gen_time_ms` as the epoch (09:00:00 KST) with a large negative lag. The live delivery sample needs defined rendering for unstamped records, gaps and pending checkpoints.
- **N5 (L43–44):** The page cites external figures (court reports with minutes and KRW amounts) that are neither measured nor planned. Add a "cited (source, date)" class and a check that enforces the classes.
- **N6 (L68–69, L103):** The units disagree. "4.7 MB" is 4,939,238 decoded bytes, i.e. 4.71 MiB; the UI divides by 1,048,576 but prints "MB"; the button says "about 5 MB". Transfer size with compression is smaller. Pick one unit and say whether it is decoded or transferred size.
- **N7 (L147; verifier.js L211–229):** Each keystroke starts an async re-check against a shared, mutated `working` array, and results render in whatever order they finish. A stale result could show "Verified" after a tampering edit. Add a generation counter so only the latest result renders.
- **N8 (room3d.js L43, L47, L170):** Config strings go into innerHTML without escaping. The risk is small (same-origin content, scripts blocked by the CSP), but it is inconsistent with verifier.js's `esc()`. Use textContent or `esc()`.

**Facts I checked directly:**
- The JSON fingerprint equals SHA-256 of the JSON key.
- Record 3's stamp lag is −163 ms.
- The vendor byte totals above, from the files on disk.
- Spark starts a Worker from a `data:text/javascript` URL.
- The three.js files carry jsDelivr's "do not use SRI" header; the Spark file has no version string.
- The TSA requests set `cert_req: True`.
- After "Recompute hashes", the time-stamp column does not change.
