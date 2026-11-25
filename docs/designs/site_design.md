# Testied public site: design and frontend architecture

*   **Author:** Claude (Elephant) for RISCON Labs
*   **Status:** v2, revised after the EGM review of 2026-11-09 (see
    `docs/designs/reviews/consolidated_review_report.md`). Describes the site as
    built and deployed, including this round's changes.
*   **Date:** 2026-11-09

--------------------------------------------------------------------------------

## Overview

Testied is a record-sealing product for hospitals. It takes events that hospital
systems already produce (bed-exit sensors, nurse call, staff badges, EMR entries,
fetal monitors, external EEG and BCI devices), chains each record to the previous
one with SHA-256, signs it with an Ed25519 key held outside the ledger, and gets
an RFC 3161 time stamp from an independent time-stamp authority (TSA). It never
interprets clinical data.

The public site at `https://testied.risconlabs.com` is for hospital quality and
patient-safety directors, hospital counsel and heads of obstetrics. Testied has no
customers, certifications or track record, so the site does not ask to be
trusted: it lets the visitor check sealed records in their own browser, break
them, and re-check them without Testied's code at all. Testied is edition 22 of
SIMUL, a fully orchestrated company built by simul.risconlabs.com, and the site
says so. All sample data is synthetic; the cryptography and the sealing code are
the production ones.

## The Problem

A company with no history cannot ask hospitals to trust a claim about integrity.
The site must (1) show the claim being checked, (2) show it failing when the
record is changed, including by someone holding the signing key, (3) give a path
to check it that does not depend on the site, and (4) keep measured facts apart
from plans. The page follows the compliance-SaaS category conventions (benchmark:
Vanta and Drata, chosen by 대표님 on 2026-11-09); its distinctive parts are working
demonstrations.

## Goals

*   **Verified on load.** A first-time visitor on a 1440 px desktop sees the hero
    status turn from "Checking…" to "Verified" within the first viewport. The
    status reflects checks run by `ledger-core.js` in their browser.
*   **Four ways to break it.** In the tamper test the visitor can:
    *   edit any of three fields and see the edited record fail;
    *   recompute hashes without the key and see the signatures, the time-stamp
        binding and the checkpoint fail;
    *   load a rewrite made with the real key and see it caught by the late time
        stamps and the outstanding checkpoint;
    *   restore the original.
*   **A sealed delivery.** A synthetic emergency caesarean (27 records over 34
    minutes) is verified in the browser. Everything shown is drawn from the sealed
    records: traces, the sealed monitoring gap, the decision, consent and delivery
    marks, and the anaesthesia EEG output as sent. The decision-to-delivery time is
    recomputed and compared with the sealed value. Backdating the decision makes it
    fail.
*   **Rooms that can be walked.** Each sample has a World Labs room the visitor can
    walk through, look around and zoom in. Pins sit on real surfaces, and each pin's
    colour follows the live verification of its records.
*   **Checkable without this site.** A 150-line script (`/verify/testied_verify.py`)
    reaches the same verdicts as the sealing core. The page prints:
    *   the script's SHA-256;
    *   the full key and its fingerprint;
    *   the FreeTSA root fingerprint.
*   **Every figure is classed.** Each figure on the site belongs to one of five
    classes: measured (with a date), planned or target, decided (a dated decision,
    e.g. prices), cited (with source and date), or illustrative (the generated
    rooms and images). No customers, logos, certifications or outcomes are invented.
*   **English and Korean.** Both work from 390 px to 1440 px wide with no
    horizontal page scroll, and the verifier pages load no third-party scripts.

## Non-Goals

*   **No backend.** No forms, accounts, cookies or analytics; pilot requests go to
    risconlabs.com.
*   **TSA signature and chain stay offline.** The browser does not check the TSA's
    CMS signature or certificate chain. It checks that each token names its record
    and reads the issue time from it. The authority's signature is checked with
    OpenSSL or `testied_verify.py`, and the page says so.
*   **The rooms carry no evidential weight.** They are illustrations for quality
    directors and SIMUL reviewers. Their success criterion is "a pin turns red when
    its record is changed". They never show distances, paths or trajectories, which
    would be a reconstruction. Each room says "illustration only" in the viewport.
*   **No regulatory claim.** The page says the product is designed as
    record-sealing software and that classification has not been confirmed.

## Risks and Mitigations

| Risk | How it is detected | Mitigation |
|---|---|---|
| The verifier trusts a substituted ledger file and key. | `tools/check_site.mjs` compares the pinned key with all three samples. The browser compares the pinned key with the pinned fingerprint. | The key and fingerprint are pinned in the page (`#tw-trust`). The file's key is never trusted. The full key is printed for offline use. |
| A time is shown as verified when it is not. | Golden vectors include imprint mismatch, a stamp-lag violation and a swapped checkpoint token. | Times are read from the token (`genTime`), never from the ledger column. A token that names another record fails. |
| A key holder rewrites history. | The key-holder sample, generated by the production core. | Late stamps and the outstanding checkpoint expose it. The known limit (a rewrite within 5 minutes, before a checkpoint leaves) is stated in PRODUCT.md. |
| The JS verifier drifts from the Python core. | `node --test tests/` against vectors exported by the core. | One shared `ledger-core.js`, with the parity table below. |
| Third-party 3D code reaches the verifier. | Review of `_headers` and the frame's `sandbox` attribute. | The room runs in `/room/`, an iframe sandboxed without `allow-same-origin` (opaque origin), under its own policy. The verifier pages allow no WebAssembly and no workers. |
| Vendor files go stale or mix versions. | `check_site.mjs` verifies every vendor file against `vendor/manifest.json`. | Files are byte-identical to the npm tarballs, sit under versioned paths, and are immutable. `tools/fetch_vendor.sh` checks the registry integrity. |
| A browser lacks Ed25519, WebGL2 or WebAssembly. | Capability checks before any download. | Signatures show as "not checked", in amber "Partly checked", never "fails". The room says what it needs and downloads nothing. |
| A figure copied by hand goes stale (keys, test counts, sizes). | `check_site.mjs`, run as the deploy gate. | Compare-only checks; no generated HTML. |
| The Korean font is too heavy. | File size in the check output. | A subset (107 KB) with a content-hashed name, and system Korean fallbacks. |
| Cloudflare injects an analytics beacon. | A CSP error in the console. | Closed 2026-11-10: a zone Configuration Rule (`http.host eq "testied.risconlabs.com"` → Disable RUM) stops injection on this host only; other risconlabs.com sites keep Web Analytics. The CSP still blocks it if the rule is ever removed. |
| Accessibility regressions. | Manual keyboard and screen-reader pass in the verification plan. | See the accessibility requirements. |

## Open Questions

*   **Second origin for the fingerprint.** Publishing the key fingerprint on
    risconlabs.com as well would make the pin stronger than a same-origin copy.
    That means changing another site. Owner: 대표님. Default: not done.
*   **Production TSA.** FreeTSA is the demo TSA. The production authority (for
    example a Korean accredited TSA) is decided per hospital contract. Owner:
    대표님.

## Critical User Journeys (CUJs)

### CUJ 1: Quality director checks that the sample is real

*   **Given**: `/` on a desktop browser with Ed25519 in WebCrypto.
*   **When**: The page loads.
*   **Then**: `verifier.js` runs `verifyChain` on `/data/sample-ledger.json` with
    the pinned key. The hero status turns "Verified", and each seal chip shows the
    TSA time read from that record's token plus a hash prefix.

### CUJ 2: Counsel tries to alter a record

*   **Given**: CUJ 1 has completed.
*   **When / Then**:
    *   Changing the nurse arrival to 9.4 s makes record 2 fail its hash and
        signature. Its token now names a different record.
    *   "Recompute hashes without the key" passes the hashes and links. The
        signatures and token binding on records 2–4 fail, and so does the
        checkpoint.
    *   "Rewrite with the real key" passes every hash, link and signature. The new
        stamps are about 75 minutes late, and the checkpoint from the night no
        longer matches.
    *   "Restore the original" returns everything to Verified.
    *   In each case the ward room's pins follow.

### CUJ 3: Obstetric lead checks the delivery

*   **Given**: The visitor scrolls to the delivery section.
*   **When**: The section comes within 600 px of the viewport.
*   **Then**:
    *   27 records are verified.
    *   The chart is drawn from the sealed records:
        *   the 6-minute monitoring gap is shaded;
        *   the decision, consent and delivery are marked;
        *   the EEG values are shown as sent.
    *   "12.8 min" is recomputed from the sealed decision and delivery times and
        matches the sealed value.
*   **When** the visitor presses "Backdate the decision by 5 minutes":
    *   the decision record fails;
    *   the decision-to-delivery figure turns red and says it cannot be relied on;
    *   the delivery room's decision pin turns red.

### CUJ 4: Visitor walks into a room

*   **Given**: WebGL2 and WebAssembly.
*   **When**: The visitor presses "Walk into the room" (ward) or "Walk into the
    delivery room".
*   **Then**: A full-window dialog opens the sandboxed `/room/` frame. A percentage
    bar fills as the files download, then shows "Building…", then the room.
    *   **Walking**: drag to look, W A S D or the arrows to walk, a click or tap on
        the floor to go there, scroll or pinch to zoom. On-screen buttons do the
        same with one pointer.
    *   **Collision**: walking stops at walls and furniture, using a floor grid
        derived from the World Labs world, within 2.5 m of the start.
    *   **Pins**: pressing a pin walks to about 1.3 m from it. Out-of-view pins
        wait at the edge with an arrow.
    *   **Records outside the room**: records from elsewhere (the guardian
        notification; OR-1's EEG output and the delivery) are listed under
        "Outside the room".

### CUJ 5: Visitor checks without the site

*   **When**: The visitor downloads the sample, `testied_verify.py` and FreeTSA's
    root, and runs the printed command.
*   **Then**: The script reports "valid · all records time-stamped in time". On the
    key-holder sample it reports the checkpoint error and the late stamps.

### CUJ 6: Edge cases

*   **No Ed25519**: signatures show "Not checked" and the status is amber
    "Partly checked".
*   **No WebGL2 or WebAssembly**: the room says what it needs and downloads
    nothing.
*   **Network failure in the room**: a "Try again" button appears.
*   **Screen reader**: each result is announced once, and the room lists its pins
    as text.
*   **Narrow screen (390 px)**: the check table becomes one labelled card per
    record.

## Technical Plan (Architecture)

Static files only, served as Cloudflare Workers static assets (`wrangler.json`,
Worker `testied`, custom domain). No build step for the served site; the tools
below prepare data and check it.

```text
public/
  index.html, ko/index.html   markup + JSON blocks: #tw-trust (pinned key and
                              fingerprint), #tw-strings, #ob-strings, #room-config
  styles/site.css             site stylesheet; styles/room.css for the room frame
  scripts/ledger-core.js      ES module, no DOM: canon, recordDigest, fingerprint,
                              parseTimestampToken (bounded DER walk), verifyChain,
                              resealAsInsider. Shared by everything below.
  scripts/verifier.js         ward sample + tamper test (module)
  scripts/delivery.js         delivery demo: chart, facts, backdate test (module)
  scripts/room-dialog.js      dialog, full screen, off-room list; relays ledger
                              rows to the room frame by postMessage
  room/index.html             the room frame (own CSP in a meta tag, import map
                              allowed by hash); scripts/room3d.js runs it
  scene/<room>.json           room config: splat, size, pins → ledger seqs, labels
  scene/<room>.geometry.json  floor height, walkable grid, pin anchors (generated)
  scene/*.spz, *.webp         World Labs worlds (100k splats) and hero stills
  data/sample-ledger.json             ward incident, 4 records
  data/sample-ledger-keyholder.json   the same, rewritten with the real key
  data/delivery-sample.json           delivery case, 27 records
  verify/testied_verify.py    standalone verifier (Python + cryptography + openssl)
  vendor/three-0.187.0/, vendor/spark-2.4.0/   npm files, byte-identical
  vendor/manifest.json        package integrity, file sizes and SHA-256
  fonts/                      Public Sans, Red Hat Mono, Pretendard subset
  _headers                    policies and caching
tools/
  check_site.mjs              deploy gate (compare-only)
  make_sample_ledger.py, make_delivery_sample.py, make_keyholder_rewrite.py
  make_golden_vectors.py      test vectors from the Python core
  make_room_geometry.py       collider mesh → floor grid + pin anchors
  fetch_vendor.sh, subset_font.py
tests/ledger-core.test.mjs, tests/vectors/v3/
```

Data flow:

```text
sample-ledger.json ─┐
keyholder.json ─────┼─ verifier.js ─ ledger-core.verifyChain ─ hero, check table
delivery-sample.json ─ delivery.js ─ ledger-core.verifyChain ─ chart, facts
           both emit "tw:ledger" {ledger: "ward"|"delivery", rows:[{seq, ok, genTimeMs, hash}]}
                     └─> room-dialog.js ─ postMessage("*") ─> /room/ frame pins
/room/?room=<id>&lang=<l>: capability check → fetch scene/<id>.json, geometry,
   vendor/manifest.json → download vendor + splat with counted bytes → import
   "three" (import map) and Spark → SplatMesh → walk/look/zoom loop
```

### What the browser checks, compared with the core

| Check | Python core | `ledger-core.js` (browser) | `testied_verify.py` |
|---|---|---|---|
| Content hash over canonical header and stored payload | yes | yes | yes |
| `prev_hash` link, seq continuity | yes | yes | yes |
| Signer is a trusted key passed in (never the file's) | yes | yes (pinned) | yes (`--key`) |
| Ed25519 signature | yes | yes; "not checked" if unsupported | yes |
| Token names this record (messageImprint) | yes (via OpenSSL) | yes (DER walk) | yes (OpenSSL) |
| Token issue time and stamp lag (5 min, ±2 min skew) | yes | yes | yes |
| TSA signature and certificate chain | yes (OpenSSL) | no; stated on the page | yes (OpenSSL) |
| Ingest lag (2 min) | yes | yes | yes |
| Checkpoint signature, token, head match | yes | yes | yes |

`canon()` matches Python `json.dumps(sort_keys=True, separators=(",", ":"),
ensure_ascii=False)` for the values the core canonicalises: headers and
checkpoint bodies (integers in the safe range, strings, nested objects). It
sorts keys by code point and rejects non-finite or unsafe numbers. Payloads are
hashed as stored and never re-serialised.

### Rooms

*   **Geometry.** `tools/make_room_geometry.py` reads the World Labs collider mesh
    (GLB; 5.5 MB ward, 2.1 MB delivery) and the splat, and checks that they share
    one frame. Splat-to-mesh median distance is 1.5 cm (ward) and 0.9 cm
    (delivery) under identity, and the (u, v) convention correlates r ≈ 0.95 with
    the panorama colours. It then works out:
    *   **Floor height and scale.** `metric_scale_factor` is metres per unit, and
        `ground_plane_offset` is the eye height: 1.60 m (ward) and 1.48 m
        (delivery).
    *   **Walkable grid.** 10 cm cells, 0.25 m body radius, keeping only the area
        connected to the start. Free floor is judged from the splats, not the
        mesh. The collider mesh is one stretched membrane: it drapes from the
        tops of beds and carts to the floor, and parts of the open floor float
        0.3–0.9 m up. A mesh rule would leave 1.2 m² in the ward. The walkable
        area is 3.0 m² (ward) and 27.3 m² (delivery).
    *   **Pin anchors.** Each pin's first surface along its panorama direction
        (u, v), cross-checked between mesh and splat.

    The browser gets only that JSON (1.5 KB and 3.3 KB) and keeps walking within
    2.5 m of the start, where the splats are dense. Seen from the start, the pins
    sit where the panorama puts them; when you walk, they stay on their surfaces.
*   **Isolation.** The room runs in `/room/`, inside
    `<iframe sandbox="allow-scripts">`.
    *   `_headers` detaches the site policy for `/room/*`. The page sets its own
        policy: `'wasm-unsafe-eval'`, workers from `blob:` and `data:`, and the
        import map by hash.
    *   Loads from the opaque origin are CORS requests, so `/scene/*`, `/vendor/*`,
        `/fonts/*` and `room3d.js` send `Access-Control-Allow-Origin: *`.
    *   Messages to the frame carry only public verification results.

### Visual system

*   White ground, navy ink.
*   Teal only for something the browser checked and passed. Red only for a failed
    check. Amber for planned items and "partly checked".
*   Public Sans for text, Red Hat Mono for hashes and times.
*   Authored motion: seal chips settle when first verified, and the room glides to
    a pin. Both respect reduced motion.

## Alternatives Considered

### Alternative A: Hide pricing behind a contact form

*   **Pros**: Matches most compliance vendors; no public commitment to numbers.
*   **Cons**: Needs a backend and personal-data handling, which the site otherwise
    avoids; leaves a company with no history asking for trust before showing
    anything.
*   **Reason for Rejection**: Contradicts the no-backend constraint and the
    published-price decision recorded in PRODUCT.md (2026-11-09).

### Alternative B: Full RFC 3161 verification in the browser

*   **Pros**: Everything in one place.
*   **Cons**: CMS signature and X.509 chain logic in JavaScript: a large parser
    surface for a demo.
*   **Reason for Rejection**: The bounded DER walk (imprint and time, ~110 lines)
    closes the visible gap; the authority's signature stays with OpenSSL and the
    standalone script.

### Alternative C: Panorama viewer instead of a splat room

*   **Pros**: No WebAssembly, no workers, ~1 MB instead of ~6 MB decoded.
*   **Cons**: Shows what a picture shows; pins would float when nothing moves.
*   **Reason for Rejection**: A fixed-viewpoint splat was the worst option (all the
    cost, no gain). Walking with collision gives parallax and pins on surfaces, and
    the sandboxed frame takes the cost off the verifier. 대표님 asked for movement
    and zoom on 2026-11-09.

### Alternative D: Pure-JS Ed25519 fallback (e.g. noble-ed25519)

*   **Pros**: Signatures checked on older browsers.
*   **Cons**: Third-party cryptography inside the verifier; "your browser checks" becomes "this page's code checks"; its need cannot be measured without analytics.
*   **Reason for Rejection**: A neutral "not checked" state plus the standalone script.

### Alternative E: Generate the trust block and facts into the HTML

*   **Pros**: No hand-copied values.
*   **Cons**: Couples the data tools to the markup; an unread generator can write
    wrong facts silently.
*   **Reason for Rejection**: A compare-only gate (`check_site.mjs`) catches drift
    without writing pages.

### Alternative F: Full Pretendard (2.06 MB) or a CDN split font

*   **Reason for Rejection**: A 107 KB subset of the page's own characters with
    system fallbacks; no third-party origin.

--------------------------------------------------------------------------------

## Non-Functional Requirements

*   **Security**:
    *   Verifier pages: `script-src 'self'`, `worker-src 'none'`, no WebAssembly,
        no inline scripts or style attributes, `frame-ancestors 'none'`.
    *   Headers: HSTS and `Cross-Origin-Opener-Policy: same-origin`.
    *   Room frame: sandboxed, with its own policy.
    *   No cookies, forms or analytics.
*   **Performance**: the verifier page without the room loads:
    *   fonts: ~46 KB Latin, plus 107 KB Korean on `/ko/`;
    *   one 31 KB image;
    *   the 37 KB ward sample.

    The 226 KB delivery sample loads only when its section is near. The room loads
    only on request, measured on production 2026-11-09:
    *   ward: 2.58 MB transferred (6.18 MB decoded);
    *   delivery: 2.53 MB transferred;
    *   of that, three.js is 0.43 MB and Spark 0.91 MB with Brotli; the splat
        files are already compressed.

    The progress bar shows percent of decoded bytes, and the buttons state the
    transfer size.
*   **Accessibility (WCAG 2.2 AA)**:
    *   Every control is keyboard-operable.
    *   The room can be walked, turned and zoomed by keyboard and by single-pointer
        buttons (2.5.7).
    *   Each result is announced once (no change, no write).
    *   Both motions honour `prefers-reduced-motion`.
    *   The dialog returns focus on close.
    *   Pins are buttons, plus a text list.
*   **Rollout and rollback**:
    *   Deploy only after `node tools/check_site.mjs` passes, then
        `npx wrangler@4 deploy`.
    *   Cloudflare keeps prior versions for rollback.
    *   The vendor and font paths are versioned, so a rollback never mixes cached
        files.

--------------------------------------------------------------------------------

## Additional Resources

*   `PRODUCT.md` (product brief, decisions, evidence on hand), `DESIGN.md` (visual
    system), `.impeccable/surfaces/public-index-html.md`
*   Sealing core: `/Volumes/Dionyas/RE/worldlabs_bci_rea/prod_engine/evidence_seal.py`
    and `obstetric_evidence_service.py`
*   World Labs Marble API (worlds, collider meshes); Spark (sparkjs.dev) Gaussian
    splat renderer; FreeTSA (freetsa.org), the demo RFC 3161 TSA

## Future Improvements

*   **Smaller room payload**: Spark's `.rad` streaming level of detail instead of a
    full `.spz`.
*   **Batch stamping**: one TSA token per minute through a Merkle tree, for large
    hospitals (listed as planned on the page).

--------------------------------------------------------------------------------

## Detailed Implementation Plan

Done in this round, in this order. Each phase left the site deployable and was
checked before the next.

1.  **Core.** Create `scripts/ledger-core.js`, `tools/make_golden_vectors.py`,
    `tests/ledger-core.test.mjs` and `tests/vectors/v3/`. Gate: `node --test tests/`
    passes against the Python vectors and all three samples.
2.  **Ward verifier.** Modify `scripts/verifier.js` (module on ledger-core) and both
    HTML pages (`#tw-trust`, tamper buttons, hero copy, offline steps). Create
    `data/sample-ledger-keyholder.json` with `tools/make_keyholder_rewrite.py`.
    Gate: the four tamper paths behave as in CUJ 2.
3.  **Delivery demo.** Create `scripts/delivery.js` and its section markup and
    strings in both pages, and add the delivery styles in `site.css`. The data,
    `data/delivery-sample.json`, comes from `tools/make_delivery_sample.py` (34
    minutes in real time, with FreeTSA). Gate: CUJ 3.
4.  **Rooms.**
    *   Create `room/index.html`, `styles/room.css`, `scripts/room-dialog.js`,
        `scene/{ward,delivery}.json` and `tools/make_room_geometry.py`, which
        writes `scene/*.geometry.json`.
    *   Rewrite `scripts/room3d.js`.
    *   Move vendor files to versioned paths with `vendor/manifest.json`.
    *   Modify `_headers`.

    Gate: CUJ 4 in `wrangler dev`, where `_headers` applies.
5.  **Offline path and gate.** Create `verify/testied_verify.py`,
    `tools/check_site.mjs` and `tools/subset_font.py` (the Korean subset). Gate:
    the script matches the core on all three samples, and the check passes.

### Verification Plan

*   **Gate**: `node tools/check_site.mjs` (add `--python` to run the 27 Python
    tests). It checks:
    *   keys and fingerprints against the samples;
    *   test and record counts against the files;
    *   vendor files against the manifest;
    *   the import-map hash;
    *   room sizes, anchors and pin–record links;
    *   that external links open in a new tab;
    *   that the en and ko pages have the same ids;
    *   the `ledger-core` tests.
*   **Standalone**: `testied_verify.py` on the three samples gives valid, invalid
    (checkpoint and late stamps) and valid.
*   **Browser** (`wrangler dev`, then production):
    *   CUJ 1–4 by script and by eye;
    *   room walking, collision, zoom, pins;
    *   1440 px and 390 px, English and Korean.
*   **Static analysis**: `~/.claude/skills/impeccable/scripts/impeccable detect`
    on both pages.

--------------------------------------------------------------------------------

*Drafted with EGM; revised after review.*
