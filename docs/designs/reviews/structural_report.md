Structural Goldfish — REVIEW of /Volumes/Dionyas/RE/testied-site/docs/designs/site_design.md, lines 1–222, against feature-spec-standard.md

Extracted outline (in range)
H1 Testied public site (L1) → metadata bullets (L3–5) → HR (L7) → H2 Overview (L9) → H2 The Problem (L22) → H2 Goals (L33) → H2 Non-Goals (L50) → H2 Open Questions (L60) → H2 Critical User Journeys, with H3 CUJ 1–4 (L76–114) → H2 Technical Plan (Architecture) (L116), with no H3s, two ```text fences closed correctly at L121–139 and L143–150 → H2 Alternatives Considered, with H3 A/B/C (L169–192) → HR (L194) → H2 Non-Functional Requirements (L196) → HR (L208) → H3 Additional Resources (L210) → H3 Future Improvements (L215) → HR (L221).

What maps to the standard:
- Problem Statement → "The Problem"
- Goals & Non-Goals → present
- Proposed Architecture → "Technical Plan (Architecture)"
- Alternatives Considered → present
- Risks & Mitigations → missing

---

1. Severity: Blocker
   Affected Scope: Whole range; there is no Risks & Mitigations section. Risk material is spread across L53–54, L68–74, L198–201 and L219.
   Discrepancy Description & Rationale: The standard requires a Requirements item "Risks & Mitigations" and says, under "Risks & Limits", that the spec "must identify potential failure modes, security implications, scalability limits, and how they will be mitigated." No section in range does this.
   - Known risks are filed as Open Questions with no mitigation: the 4.7 MB cold load, the CSP-blocked Cloudflare beacon error, and the key fingerprint that must be updated by hand.
   - The one mitigation that exists ("Smaller 3D payload", L219) sits in Future Improvements, separated from its risk at L68.
   - The security trade-offs `'wasm-unsafe-eval'` and `worker-src blob: data:` (L198–200) are stated as policy, with no risk or mitigation.
   - Failure modes are undocumented. CUJ 1's Given (L80–81) assumes Ed25519 support in WebCrypto, and CUJ 3's Given (L101) assumes WebGL2 and WebAssembly. Nothing says what the visitor sees without these, or when `/data/sample-ledger.json` fails to load. The code already handles these cases:
     - `public/scripts/verifier.js` L60–66 sets `edSupported = false`.
     - `verifier.js` L313–321 shows the `S.loadFailed` warn state.
     - `public/scripts/room3d.js` L116–120, L129–133 and L151–154 show `S.failed`.
   - The system's main integrity limit is missing from the range. PRODUCT.md lists it under "Constraints": a key holder who rewrites within the stamp-lag window, before a checkpoint leaves the building, leaves no trace. This matters because the page's stated aim (L16–18) is to convince counsel that records are provably unaltered.
   - Fix: add `## Risks & Mitigations` between Alternatives Considered and Non-Functional Requirements. Give one bullet per risk, using the doc's existing bold-label style (`**Risk**:` / `**Mitigation**:`). Move L68–74 into it.

2. Severity: Major
   Affected Scope: Alternatives Considered → Alternative A, L176. The same pattern appears at L183 (B), L191 (C) and L28.
   Discrepancy Description & Rationale: The standard (L19–21) says rejection rationales "must not attribute a rejection to a maintainer without linking their issue, discussion, or PR."
   - L176, "Rejected by the founder: prices are a trust device," attributes the rejection with no link. What follows the colon is a claim, not a technical or scope trade-off. The concrete trade-off appears only in Cons (L174–175).
   - Fix for A: state the trade-off itself. A contact form needs a backend and personal-data handling, which conflicts with Non-Goal L52 ("No backend, forms…") and with `form-action 'none'` in `public/_headers`. Cite the decision record: PRODUCT.md "Evidence on Hand" records the pricing decision of 2026-11-09.
   - B and C ("Rejected by author:") carry concrete rationales, so the attribution prefix adds nothing; drop it so all three alternatives read alike.
   - L28, "(the user chose the category standard, with Vanta and Drata as the quality bar)", attributes a design decision to an unnamed "user" with no record. A new reader cannot tell who that is, since the Author line names Claude for RISCON Labs.

3. Severity: Major
   Affected Scope: L208–219, the headings `### Additional Resources` and `### Future Improvements`.
   Discrepancy Description & Rationale: Both H3s follow H2 `## Non-Functional Requirements` (L196). A thematic break (`---`, L208) does not reset the Markdown outline. So in any table of contents or rendered outline these become sub-sections of Non-Functional Requirements, which they are not. Every other peer section in the document is H2. Fix: promote both to H2, or group them under one H2 appendix heading.

4. Severity: Major
   Affected Scope: Non-Functional Requirements, L196–206.
   Discrepancy Description & Rationale: The section has only Security & Privacy, Performance, and Rollout & Rollback.
   - It has no Accessibility entry, although PRODUCT.md "Accessibility & Inclusion" requires WCAG 2.2 AA and says the verifier must work by keyboard and announce results to screen readers.
   - `public/index.html` already uses `role="status"` (L57, L416) and `aria-live="polite"` (L184), so the spec has no home for behaviour that is already built.
   - Goals L45–46 commit to English and Korean and to widths from 390 to 1440 px, but no NFR bullet covers i18n or responsive behaviour.
   - Fix: add `**Accessibility**:` and `**Internationalisation & Responsive**:` bullets.

5. Severity: Major
   Affected Scope: Open Questions, L60–74, and its placement.
   Discrepancy Description & Rationale: The section mixes three kinds of item, and none is phrased as a question with options or an owner.
   - L62–67 are pending deliverables (the delivery-room section and its 3D scene). They duplicate Future Improvements L217–218 and Implementation Plan items 1–3 (L227–249, just outside the range). The delivery-room scope is therefore written in three places, which invites drift.
   - L68–74 are risks; see finding 1.
   - The only real decision, whether to allow the beacon or keep blocking it, is pushed out of range to Implementation Plan item 4 (L254–255), which is still worded "Decide whether…".
   - The section also sits between Non-Goals and CUJs, before the architecture it questions.
   - Fix: keep only undecided items, each worded as a decision. Move the risks to Risks & Mitigations and the deliverables to Future Improvements. Place the section after Alternatives and Risks.

6. Severity: Nit
   Affected Scope: L22 "The Problem" and L116 "Technical Plan (Architecture)".
   Discrepancy Description & Rationale:
   - Both headings differ from the standard's labels ("Problem Statement", "Proposed Architecture"). The mapping can be inferred, but exact labels make conformance checks mechanical.
   - The Problem section (L26–31) also contains the solution ("The proposed solution is a conventional compliance-SaaS page…"). That content belongs in Overview or the Technical Plan.

7. Severity: Nit
   Affected Scope: Technical Plan, L116–167.
   Discrepancy Description & Rationale:
   - The section is split by run-in labels ("Data flow:" L141, "Pins:" L160, "Visual system:" L165) plus one unlabelled paragraph (L152, the verification algorithm). CUJs and Alternatives, by contrast, use H3s. Use H3s here too: component layout, data flow, verification algorithm, pin projection.
   - "Visual system" (L165–167) restates design-system content from DESIGN.md, a second source that can drift. Link DESIGN.md instead.

8. Severity: Nit
   Affected Scope: Component tree, L122–138.
   Discrepancy Description & Rationale: The tree does not match the actual `public/`.
   - It omits `404.html` (required by `wrangler.json` `not_found_handling: "404-page"`), `favicon.svg`, `scene/ward-room.webp.json` and `vendor/three.core.js`.
   - It does not name `vendor/spark.module.min.js`.
   - L123 puts two entries on one line ("index.html, ko/index.html"), breaking the one-entry-per-line convention used everywhere else.
   - `wrangler.json` (L118) and `tools/` (used by the Verification Plan) are outside the tree, which has no repo root.

9. Severity: Nit
   Affected Scope: L68–69, repeated at L103 and L202–204.
   Discrepancy Description & Rationale: "About 4.7 MB (Spark 2.85 MB, three.js 0.8 MB, the 1.2 MB splat)" does not add up: the parts sum to 4.85.
   - Measured on disk:

     | File(s) | Bytes |
     |---|---|
     | spark.module.min.js | 2,852,402 |
     | three.core.js + three.module.min.js | 814,239 |
     | OrbitControls.js + Pass.js (not in the breakdown) | 45,180 |
     | ward-room-100k.spz | 1,227,417 |
     | **Total** | **4,939,238** |

   - The total is 4.94 MB in decimal units, or 4.71 MiB. So the 4.7 figure is in MiB while the parts are in decimal MB.
   - Pick one unit and keep a single canonical statement that the other two places reference.

10. Severity: Nit
    Affected Scope: L7, L194, L208, L221.
    Discrepancy Description & Rationale: Horizontal rules are placed unevenly.
    - One follows the front matter.
    - None separates the seven H2 sections from L9 to L169.
    - Then one appears before Non-Functional Requirements, one before Additional Resources and one before the Implementation Plan.
    Either separate every top-level part (front matter / body / appendix / implementation) or none.

11. Severity: Nit
    Affected Scope: L16, L20, L52, L212–213, and unlinked references throughout.
    Discrepancy Description & Rationale: Links are styled inconsistently.
    - L16 puts the site URL in a code span, so it is not clickable. L20 (`simul.risconlabs.com`) and L52 (`risconlabs.com`) are bare text.
    - L212 uses repo-relative code spans, but L213 gives an absolute local path (`/Volumes/Dionyas/RE/worldlabs_bci_rea/prod_engine/evidence_seal.py`), which will not resolve on another machine. All referenced files do exist.
    - External specs and vendors are never linked: RFC 3161, WebCrypto Ed25519, World Labs, Spark, FreeTSA.
    - Additional Resources leaves out `README.md`, `public/_headers` and `wrangler.json`, all of which the plan relies on.

12. Severity: Nit
    Affected Scope: Goals (L35–48) against CUJs (L76–114).
    Discrepancy Description & Rationale: There are six Goals and four CUJs.
    - No CUJ traces to these Goals: no third-party scripts under a strict CSP, the Korean page, or published pricing.
    - CUJ 4 covers 390 px only, not 1440 px or `/ko/`.
    Add CUJs for these, or state that the Non-Functional Requirements or the Verification Plan cover them.

13. Severity: Nit
    Affected Scope: Alternatives Considered, L169–192, measured against Goals L37–42.
    Discrepancy Description & Rationale: The three alternatives cover pricing, in-browser checking of RFC 3161 time stamps, and how the 3D libraries are loaded. None covers the 3D room approach itself: a Gaussian splat world against a static panorama or a 2D annotated image. That is the doc's largest cost item (the cold load in finding 9) and a stated Goal. Under the Alternatives Rule, that choice is presented as a single path.

14. Severity: Nit
    Affected Scope: L153–154, L198–200; line length at L146, L149, L213, L219.
    Discrepancy Description & Rationale:
    - Inline code spans are split across hard wraps: the header key list, and `script-src 'self' 'wasm-unsafe-eval'` / `worker-src 'self' blob: data:`. They render, but grepping or copying them gives broken strings.
    - Several lines exceed the doc's 80-column wrap: L146 (93 characters, inside a code block), L213 (86), L149 and L219 (82).

Confirmed clean: both code fences are closed. All four `---` are valid thematic breaks with a blank line before them, so none becomes a setext heading. Bullet markers (`*` followed by three spaces) and the four-space continuation indent are consistent. The bold-label patterns are uniform within their sections: Given/When/Then, Pros/Cons/Reason for Rejection, and the NFR labels. Every code identifier named in the doc exists in source: `tw:ledger`, `__twLedger`, `downloadAll`, `#tw-strings`, `#room-config`, `SplatMesh({fileBytes})`, `#edit-arrival`, `data-state`, `RISCON-EVIDENCE-V3`, and the button labels.
