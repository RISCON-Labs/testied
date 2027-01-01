---
name: TESTIED
description: Sealed, signed and independently time-stamped evidence for hospital care records.
colors:
  ground: "#dfebe8"
  surface: "#f4f1e8"
  sunk: "#cfe0dc"
  ink: "#111c33"
  ink-2: "#33405a"
  line: "#919ea6"
  line-2: "#616f7b"
  tick: "#838f97"
  accent: "#1b524b"
  action: "#15233f"
  stitch: "#c06305"
  seal-brass: "#b98f45"
  ok: "#0d5432"
  fail: "#861d47"
  warn: "#6e4100"
  dark-ground: "#0c1b2d"
  dark-surface: "#13273b"
  dark-sunk: "#071120"
  dark-ink: "#eef1ec"
  dark-ink-2: "#b9c3d6"
  dark-line: "#3d536b"
  dark-line-2: "#758794"
  dark-tick: "#4a617a"
  dark-accent: "#91c0b5"
  dark-action: "#e6e1d5"
  dark-stitch: "#ef8743"
  dark-seal-brass: "#cfa85f"
  dark-ok: "#74d29b"
  dark-fail: "#ff94a6"
  dark-warn: "#edb85f"
typography:
  display:
    fontFamily: "GW Display Figures, Marcellus, Testied KO Serif, serif"
    fontSize: "clamp(2.4rem, 4.9vw, 4.75rem)"
    fontWeight: 400
    lineHeight: 1.04
  display-ko:
    fontFamily: "GW Display Figures, Marcellus, Testied KO Serif, serif"
    fontSize: "clamp(2.1rem, 4.2vw, 4rem)"
    fontWeight: 400
    lineHeight: 1.22
    letterSpacing: "-0.025em"
  headline:
    fontFamily: "GW Display Figures, Marcellus, Testied KO Serif, serif"
    fontSize: "clamp(1.9rem, 3.2vw, 3.1rem)"
    fontWeight: 400
    lineHeight: 1.12
  title:
    fontFamily: "Commissioner, Wanted Sans KO, system-ui, sans-serif"
    fontSize: "1.25rem"
    fontWeight: 600
    lineHeight: 1.35
  body:
    fontFamily: "Commissioner, Wanted Sans KO, system-ui, sans-serif"
    fontSize: "1.0625rem"
    fontWeight: 400
    lineHeight: 1.6
  data:
    fontFamily: "Martian Mono, Wanted Sans KO, ui-monospace, monospace"
    fontSize: "0.8125em"
    fontWeight: 400
rounded:
  control: "3px"
spacing:
  gutter: "clamp(16px, 4vw, 56px)"
  wrap: "1440px"
  section: "clamp(72px, 9vw, 136px)"
---

# Design System: TESTIED

This file covers the two home pages (`public/index.html`, `public/ko/index.html`), the 404 page, the five languages the Worker produces from the English page, the two verifier pages (`public/verifier/`, `public/ko/verifier/`) and the two partner charter pages (`public/partner-charter/`, `public/ko/partner-charter/`). The verifier and the partner charter share `public/styles/verifier.css`, which repeats the tokens and typefaces of `site.css` so that the air-gapped pages load a single stylesheet. Change a token in both files. The 3D room page keeps its own stylesheet.

## Idea: the joint

A record is a block on a rail. Its right edge is cut into twelve teeth, and the depth of each tooth is one hexadecimal digit of that record's SHA-256. The socket on the next block is cut from the `prev_hash` stored inside that next record. When both agree the blocks close. When someone edits a record, its hash changes, the teeth are cut again and the joint stands open.

Nothing in the shape is decorative:

| Part | What it is in the ledger |
| :--- | :--- |
| Teeth on the right edge | first 12 digits of the hash computed now, in this browser |
| Socket on the left edge | first 12 digits of the stored `prev_hash` |
| Brass seal | the Ed25519 signature; it lifts off when the signature fails |
| Tab on top | the time stamp token |
| Dark end piece | the signed checkpoint kept outside the hospital |

The second scene shows an RFC 4998 evidence record as nested shells. Each shell is one time stamp layer, engraved with its own digest. Moving the year past a root certificate's real expiry date dims that shell.

If a new element cannot name the field it is driven by, leave it out.

### The joint in the verifier

`/verifier/` draws the RFC 6962 tree of the bundle in the same language (`public/scripts/verifier-stage.js`, plain SVG).

| Part | What it is in the tree |
| :--- | :--- |
| Teeth on the right edge of a block | first 12 digits of the leaf or node hash computed now |
| Socket on the left edge of its parent | first 12 digits of the sealed hash of that child |
| Dark piece on the right | the final checkpoint, cut from the root it declares |
| Dark piece on top | the earlier checkpoint, seated on the node that covers its records |
| Brass dot | the two Ed25519 checkpoint signatures, checked together |

- A joint that does not match stands open by the distance at which no tooth collides. Everything below it moves along, so an altered record opens every joint on its own path and no other.
- The script reads the hashes `clinical-verifier.js` printed and recomputes the nodes above them with WebCrypto. A tree counts as sealed only once its own root equals the declared root. Hashes that a bundle does not supply are drawn dashed.
- Jade outlines the chosen record's path; pale jade marks the sibling nodes in its audit path. The list below the drawing states the same hashes in full.

## Colour

Pale jade ground, navy ink, titanium lines, and navy night. This is the palette the GALENOS group shares. Jade (`accent`) marks a value under the reader's hand and a focus ring; navy (`action`) fills the primary button. Brass remains in one place, the seal.

- **The stitch is this site's own thread** (`stitch`, orange). It appears only as a 1px line: under the current link, under a hovered link, in the needle and thread on the header rule, and as the short sample beside each name in the group menu. It is never a fill and never text.
- **Badges are flat**: one 1px border, one plain fill, no shadow and no gradient. A failed, blocked or missing state also carries a square.

- **Green, plum and ochre have fixed meanings**: verified, failed, planned or missing. They always come with words.
- Light and dark are both first-class. The page follows the system until the reader chooses; the choice is kept in `localStorage` only after a click.
- Text pairs meet WCAG AA in both themes. `seal-brass` is for the seal only and never for text.

## Type

- **Marcellus** with **Testied KO Serif** for Hangul: the wordmark, `h1`, `h2` and large figures. Testied KO Serif is Geist Serif KR at weight 400, subset to the Korean copy and renamed. It is a single face, declared `400 700`, so the browser never draws a false bold. Figures in headings come from **Newsreader** (`GW Display Figures`, U+0030-0039 only). Run `tools/subset_ko_serif.py` after changing Korean copy.
- **Commissioner** (flare axis at 100) for reading and controls. Its strokes widen at the ends as Marcellus does.
- **Wanted Sans** for Hangul in text. It is subset to the characters on the page; run `tools/subset_wanted_sans.py` after changing Korean copy.
- **Martian Mono** for hashes, times and field names, where 0/O, 1/l and 8/B must not be confused. It is not used for labels or mood.
- Functional text is 12px or larger. Korean uses `word-break: keep-all`.

Licences are listed in `public/fonts/OFL.txt`.

## Layout

One 1440px column with a fluid gutter. The bench comes first, at full width, because it is the product. Sections are divided by space and single hairlines; panels are used only where the reader operates something. No section numbers and no small labels above headings.

- The header is 61px and stays in view. Its lower edge is a rule drawn in CSS, ten divisions to about 80px. A needle follows the reader and leaves a running stitch behind it; under reduced motion it rests at zero. Below 1280px the links move into the menu (below 1600px in French, Spanish and German, whose labels are longer).
- The verifier console puts controls and verdicts on the left and the tree on the right, and stacks them below 1100px. Its links move into the menu below 1020px.
- Below 760px tables become stacked rows, touch targets are at least 44px, and links inside sentences get a taller touch area without moving the lines.
- No horizontal page scroll at any width from 360px. The delivery chart scrolls inside its own frame.

## Motion and 3D

- Parts move because the reader moved them, or because a check settled. There is no idle animation.
- The render loop stops when nothing moves, when the tab is hidden and when the scene is off screen. Pixel ratio is capped at 2.
- Reduced motion settles every part at once. Software renderers get fewer samples and no shadows.
- Without WebGL the ledger controls, tables and text do the same job.
- The bench is drawn untextured first. Scanned textures (`public/assets/pbr/`) follow in the background on desktops and on Android over Wi-Fi or Ethernet; every other phone or tablet shows a button that states the size, read from the manifest. The rules are in `public/scripts/bench-policy.js`, the renderer sources in `tools/pbr/src/`.
- Only the home page may compile WebAssembly and start blob workers (`public/_headers`, `worker/i18n.mjs`). Nothing else gets a wider policy.
- Sound is off until the reader turns it on. Each sound belongs to a contact: seat, jam, lift, cut, lever, tick.

## Code rules

- The charter pages are served with `script-src 'none'`: no `script` element of any kind, no theme button. They follow the system colour setting through `:root:not([data-theme])` in `verifier.css`, whose tokens must equal the `data-theme="dark"` set. The menu is a plain `details` element, and each table cell carries its `data-label` in the HTML.
- Clause numbers in the charter's headings stay, because the charter is cited by clause.
- Leaf hashes put a separator after the domain name: `\n` for `TESTIED-CLINICAL-LEAF-V1`, `\x00` for `GALENOS-DSI-ASSURANCE-LEAF-V1`. `public/verify/testied_verify.py` is the reference.
- The verifier pages are served with `connect-src 'none'`. Their scripts must not call the network in any form.
- No inline script, style element, `style` attribute or event attribute. JSON data blocks are the only inline scripts.
- `public/vendor/` is shared and stays unchanged.
- Scene code reads its data from the page or from `public/data/`; no figure is typed into a script.
- Every English string in `public/index.html` needs an entry in all five dictionaries, with the same `{placeholders}`.
