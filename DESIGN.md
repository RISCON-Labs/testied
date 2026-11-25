---
name: Testied
description: Sealed, signed and independently time-stamped evidence for hospital care records.
colors:
  abyssal-ink: "#222f30"
  graphite: "#4d5757"
  slate-muted: "#5b6565"
  ink-hover: "#2f4142"
  lichen: "#c9cbbe"
  tissue: "#e7e8e1"
  bone-white: "#f7f7f5"
  card-white: "#ffffff"
  frost: "#eeeeee"
  void-black: "#000000"
  on-deep-muted: "#b9c4c2"
  line-deep-strong: "#7a8685"
  lime: "#cef79e"
  verified-teal: "#0a6660"
  verified-teal-strong: "#084f4b"
  verified-teal-wash: "#e2f1ee"
  verified-teal-line: "#a6d3cc"
  verified-teal-on-deep: "#7fd6cb"
  failed-red: "#b42318"
  failed-red-wash: "#fdeceb"
  failed-red-line: "#f1b5ae"
  failed-red-on-deep: "#ff9d92"
  planned-amber: "#7a5000"
  planned-amber-wash: "#fdf2d8"
  planned-amber-line: "#e6cd8a"
  planned-amber-on-deep: "#f2c66d"
typography:
  display:
    fontFamily: "Public Sans, ui-sans-serif, system-ui, sans-serif"
    fontSize: "clamp(2.75rem, 6.2vw, 5.75rem)"
    fontWeight: 400
    lineHeight: 1
    letterSpacing: "-0.03em"
  display-ko:
    fontFamily: "Pretendard, Public Sans, Apple SD Gothic Neo, Noto Sans KR, sans-serif"
    fontSize: "clamp(2.5rem, 5.2vw, 4.75rem)"
    fontWeight: 400
    lineHeight: 1.12
    letterSpacing: "-0.03em"
  headline:
    fontFamily: "Public Sans, ui-sans-serif, system-ui, sans-serif"
    fontSize: "clamp(2.25rem, 4.2vw, 3.75rem)"
    fontWeight: 400
    lineHeight: 1.06
    letterSpacing: "-0.02em"
  closing:
    fontFamily: "Public Sans, ui-sans-serif, system-ui, sans-serif"
    fontSize: "clamp(2.5rem, 5vw, 4.5rem)"
    fontWeight: 400
    lineHeight: 1.04
    letterSpacing: "-0.02em"
  figure:
    fontFamily: "Public Sans, ui-sans-serif, system-ui, sans-serif"
    fontSize: "clamp(2.6rem, 4vw, 3.5rem)"
    fontWeight: 400
    lineHeight: 1
    letterSpacing: "-0.02em"
    fontFeature: "\"tnum\" 1"
  title:
    fontFamily: "Public Sans, ui-sans-serif, system-ui, sans-serif"
    fontSize: "24px"
    fontWeight: 400
    lineHeight: 1.25
    letterSpacing: "-0.006em"
  lede:
    fontFamily: "Public Sans, ui-sans-serif, system-ui, sans-serif"
    fontSize: "1.125rem"
    fontWeight: 400
    lineHeight: 1.55
  body:
    fontFamily: "Public Sans, ui-sans-serif, system-ui, sans-serif"
    fontSize: "17px"
    fontWeight: 400
    lineHeight: 1.6
    letterSpacing: "-0.001em"
    fontFeature: "\"ss01\" 1"
  label:
    fontFamily: "Red Hat Mono, ui-monospace, SF Mono, Menlo, monospace"
    fontSize: "13px"
    fontWeight: 400
    lineHeight: 1.2
    letterSpacing: "-0.02em"
  label-ko:
    fontFamily: "Pretendard, Public Sans, Apple SD Gothic Neo, sans-serif"
    fontSize: "13px"
    fontWeight: 400
    lineHeight: 1.2
    letterSpacing: "0"
  data:
    fontFamily: "Red Hat Mono, ui-monospace, SF Mono, Menlo, monospace"
    fontSize: "13px"
    fontWeight: 400
    lineHeight: 1.6
    fontFeature: "\"tnum\" 1"
  lede-hero:
    fontFamily: "Public Sans, ui-sans-serif, system-ui, sans-serif"
    fontSize: "1.25rem"
    fontWeight: 400
    lineHeight: 1.5
  body-sm:
    fontFamily: "Public Sans, ui-sans-serif, system-ui, sans-serif"
    fontSize: "15px"
    fontWeight: 400
    lineHeight: 1.55
  caption:
    fontFamily: "Public Sans, ui-sans-serif, system-ui, sans-serif"
    fontSize: "14px"
    fontWeight: 400
    lineHeight: 1.5
  label-sm:
    fontFamily: "Red Hat Mono, ui-monospace, SF Mono, Menlo, monospace"
    fontSize: "12px"
    fontWeight: 400
    lineHeight: 1.3
    letterSpacing: "-0.02em"
  body-mobile:
    fontFamily: "Public Sans, ui-sans-serif, system-ui, sans-serif"
    fontSize: "16px"
    fontWeight: 400
    lineHeight: 1.6
  headline-ko:
    fontFamily: "Pretendard, Public Sans, Apple SD Gothic Neo, Noto Sans KR, sans-serif"
    fontSize: "clamp(2rem, 3.6vw, 3.125rem)"
    fontWeight: 400
    lineHeight: 1.2
  display-mobile:
    fontFamily: "Public Sans, ui-sans-serif, system-ui, sans-serif"
    fontSize: "clamp(2.5rem, 11vw, 3.25rem)"
    fontWeight: 400
    lineHeight: 1
    letterSpacing: "-0.03em"
  display-ko-mobile:
    fontFamily: "Pretendard, Public Sans, Apple SD Gothic Neo, Noto Sans KR, sans-serif"
    fontSize: "clamp(2.125rem, 9vw, 2.75rem)"
    fontWeight: 400
    lineHeight: 1.12
    letterSpacing: "-0.03em"
  fact-value:
    fontFamily: "Public Sans, ui-sans-serif, system-ui, sans-serif"
    fontSize: "clamp(1.75rem, 2.6vw, 2.25rem)"
    fontWeight: 400
    lineHeight: 1.1
    letterSpacing: "-0.006em"
  chart:
    fontFamily: "Red Hat Mono, ui-monospace, SF Mono, Menlo, monospace"
    fontSize: "11px"
    fontWeight: 400
    lineHeight: 1.2
rounded:
  sm: "8px"
  nav: "12px"
  card: "20px"
  pill: "9999px"
spacing:
  gutter: "clamp(16px, 4vw, 32px)"
  wrap: "1200px"
  section: "clamp(80px, 9vw, 128px)"
  card-pad: "24px"
  grid-gap: "20px"
components:
  button-primary:
    backgroundColor: "{colors.abyssal-ink}"
    textColor: "{colors.card-white}"
    typography: "{typography.label}"
    rounded: "{rounded.sm}"
    padding: "4px 4px 4px 20px"
    height: "48px"
  button-primary-hover:
    backgroundColor: "{colors.ink-hover}"
  button-primary-on-dark:
    backgroundColor: "{colors.card-white}"
    textColor: "{colors.abyssal-ink}"
    typography: "{typography.label}"
    rounded: "{rounded.sm}"
    padding: "4px 4px 4px 20px"
    height: "48px"
  button-primary-on-dark-hover:
    backgroundColor: "{colors.frost}"
  button-arrow-square:
    backgroundColor: "{colors.lime}"
    rounded: "{rounded.sm}"
    size: "40px"
  button-secondary:
    backgroundColor: "transparent"
    textColor: "{colors.abyssal-ink}"
    typography: "{typography.label}"
    rounded: "{rounded.sm}"
    padding: "0 20px"
    height: "48px"
  button-secondary-hover:
    backgroundColor: "{colors.abyssal-ink}"
    textColor: "{colors.card-white}"
  button-small:
    typography: "{typography.label}"
    rounded: "{rounded.sm}"
    padding: "0 14px"
    height: "38px"
  nav-pill:
    backgroundColor: "transparent"
    textColor: "{colors.card-white}"
    typography: "{typography.label}"
    rounded: "{rounded.nav}"
    padding: "0 11px"
    height: "34px"
  nav-pill-hover:
    backgroundColor: "{colors.card-white}"
    textColor: "{colors.abyssal-ink}"
  card:
    backgroundColor: "{colors.card-white}"
    textColor: "{colors.abyssal-ink}"
    rounded: "{rounded.card}"
    padding: "24px"
  status-chip:
    backgroundColor: "transparent"
    textColor: "{colors.graphite}"
    typography: "{typography.label}"
    rounded: "{rounded.pill}"
    padding: "0 12px"
    height: "28px"
  seal-chip-verified:
    backgroundColor: "{colors.verified-teal-wash}"
    textColor: "{colors.verified-teal-strong}"
    rounded: "{rounded.pill}"
    padding: "0 10px"
    height: "26px"
  seal-chip-failed:
    backgroundColor: "{colors.failed-red-wash}"
    textColor: "{colors.failed-red}"
    rounded: "{rounded.pill}"
    padding: "0 10px"
    height: "26px"
  input:
    backgroundColor: "{colors.card-white}"
    textColor: "{colors.abyssal-ink}"
    rounded: "{rounded.sm}"
    padding: "0 12px"
    height: "44px"
  code-snippet:
    backgroundColor: "{colors.abyssal-ink}"
    textColor: "{colors.on-deep-muted}"
    typography: "{typography.data}"
    rounded: "{rounded.nav}"
    padding: "14px 16px"
---

# Design System: Testied

## Overview

**Creative North Star: "The Instrument at Midnight"**

Testied presents an evidence ledger the way a laboratory presents an instrument after hours: one dark, still field (Abyssal Ink) holding a single plain statement and a working sealed ledger, then bone-white paper for the reading. The visual reference is Refero Styles' "Integrated Biosciences", which fully replaced the earlier white/navy/teal "Canon" look. Nothing from that look carries forward except the fixed meaning of the status colours.

The system is quiet by subtraction. There is one type weight (400), and hierarchy comes from size alone. Depth comes from tone (dark field, tissue band, bone canvas, white card), never from shadow. Structure is drawn with 1px hairlines. Labels are small uppercase mono, the voice of an instrument readout. Lime is the only saturated colour, and it appears only as a micro signal. Status colours keep their meaning and never decorate.

The page rhythm runs dark → bone/tissue alternating → dark → pure black. The dark field opens and closes the page. Pure black belongs only to the footer.

**Key Characteristics:**
- Dark Abyssal Ink field for the opening and closing; Bone White canvas with Tissue alternate bands for the reading.
- Weight 400 everywhere, including headings, `strong`, table headers and summaries.
- Uppercase mono labels (Red Hat Mono); on Korean pages the same labels are set in Pretendard with 0 tracking.
- White cards on tinted ground, with no border on the card itself and no shadows; 1px Lichen hairlines inside.
- Lime only as the 40px arrow square on primary links, plus selection and focus on dark.
- Teal = verified, red = failed, amber = planned. Fixed, never decorative.
- Non-sticky header: the bar sits on the dark field and scrolls away.

## Colors

A cool, mineral palette: a green-black ink, grey-green hairlines, two warm-grey papers, and one lime signal.

### Primary
- **Abyssal Ink** (abyssal-ink): The dark field behind the header, hero, measured strip, closing section, code snippets and 3D room. It is also the body text colour and the primary button fill on light ground. Using one value as both ground and ink keeps the light and dark sections related.

### Secondary
- **Lime** (lime): The single signal colour. It fills the 40px arrow square at the end of full-size primary links, the `::selection` background, the skip link, and focus outlines inside dark regions. The brand mark's ribbons also use it (identity asset, not a usage licence).

### Tertiary (state colours, fixed meaning)
- **Verified Teal** (verified-teal, -strong, -wash, -line, -on-deep): Verified, sealed, measured. Chips use the wash fill with a teal line and strong text. Ticks and chart marks use the base teal. The on-deep variant is for check icons and code keys on the dark field.
- **Failed Red** (failed-red, -wash, -line, -on-deep): A broken chain or a failed check. It appears only when something has failed.
- **Planned Amber** (planned-amber, -wash, -line, -on-deep): Planned, not yet measured, or a gap. Used for the planned dot, gap chips and the "planned" pill.

### Neutral
- **Graphite** (graphite): Secondary text, intro paragraphs, the strong hairline (button outlines, input borders, pipeline rail), and the 1px hairline on the dark field.
- **Slate Muted** (slate-muted): Tertiary text: hints, timestamps, captions, small notes. Readable on bone and white.
- **Ink Hover** (ink-hover): Hover fill for the dark primary button.
- **Lichen** (lichen): The 1px hairline for row dividers, card internals, table rules and chip outlines on light ground.
- **Tissue** (tissue): Alternate section band and menu-item hover.
- **Bone White** (bone-white): The page canvas and the inset footer strip of cards.
- **Card White** (card-white): Cards, panels, inputs, and text on the dark field.
- **Frost** (frost): Hover fill for white buttons on dark, and minor chart gridlines.
- **On-Deep Muted** (on-deep-muted): Secondary text on the dark field and in the footer.
- **Line Deep Strong** (line-deep-strong): Ghost-button outline and separators on the dark field.
- **Void Black** (void-black): The footer background. Nothing else.

### Named Rules
**The Lime Signal Rule.** Lime is never a fill for text, a section, a card, an icon or a state. It is the 40px arrow square, the selection highlight and focus on dark. If you can see lime from across the room, it is overused.

**The Fixed Meaning Rule.** Teal means verified, red means failed, amber means planned. They never appear as decoration or brand colour, and no other hue may stand in for them.

**The One Black Rule.** Pure #000 belongs to the footer only. Every other dark surface is Abyssal Ink.

## Typography

**Body / Display Font:** Public Sans 400 (with ui-sans-serif, system-ui). *Adaptation:* the reference face is Aspekta. It is not on disk, and downloading a font file needs the founder's approval, so Public Sans stands in. Treat Public Sans as a placeholder, not the intended face.
**Label / Mono Font:** Red Hat Mono 400 (with ui-monospace, SF Mono, Menlo).
**Korean:** Pretendard (subset to the page's own characters), falling back to Apple SD Gothic Neo / Noto Sans KR. It replaces both the sans and the label font on `lang="ko"` pages.

**Character:** A plain grotesque at one weight, tightly tracked at display sizes, paired with a narrow mono for readouts. The pair reads like a lab instrument's front panel: large plain statements and small exact labels.

### Hierarchy
- **Display** (400, clamp 2.75–5.75rem, line-height 1, -0.03em; Korean clamp 2.5–4.75rem, 1.12): The hero H1 only, max ~11em wide.
- **Closing** (400, clamp 2.5–4.5rem, 1.04): The closing section H2 and the 404 title.
- **Headline** (400, clamp 2.25–3.75rem, 1.06, -0.02em; Korean 2–3.125rem, 1.2): Section H2s, max ~18em.
- **Figure** (400, clamp 2.6–3.5rem, tabular): Prices and large key values. Smaller fact values run at clamp 1.75–2.25rem.
- **Title** (400, 22–24px, 1.25, -0.006em): Card and step headings.
- **Lede** (400, 1.125rem, 1.55): Section intros in Graphite, max 40em. The hero lede runs at clamp 1.08–1.25rem.
- **Body** (400, 17px, 1.6; 16px under 620px; Korean line-height 1.7 with `word-break: keep-all`): Running text, with `ss01` on.
- **Label** (400, 11.5–13px, uppercase, -0.02em mono; Korean Pretendard with 0 tracking): Nav, buttons, chips, table headers, panel heads, plan names and the measured-strip heading. All labels go through the `--label` / `--label-track` variables, so the Korean swap is automatic.
- **Data** (400 mono, 12.5–13px, tabular numerals): Timestamps, hashes, code snippets, units.

### Named Rules
**The One Weight Rule.** Everything is 400. Headings, `strong`, `th` and `summary` are reset to 400. Emphasis comes from size, colour (Ink against Graphite) or a 1px underline, never from bold.

**The Label Swap Rule.** Every uppercase label uses `var(--label)` and `var(--label-track)`, never a hard-coded mono family. A monospace space breaks Korean word spacing, so Korean labels must fall back to Pretendard at 0 tracking.

## Layout

A centred 1200px wrap with a fluid gutter (clamp 16–32px). Sections run full-bleed with vertical padding of clamp(80px, 9vw, 128px). The closing section uses 88–128px and the hero uses 40–96px.

- **Hero:** a two-column grid (1.28fr / 1fr), bottom-aligned. Headline, lede and actions sit on the left; the white incident card sits on the right. It stacks below 1080px.
- **Measured strip:** a 180px label column plus four fact columns on the dark field, with a 1px hairline above. It drops to 2 columns at 1080px and 1 column at 620px.
- **Split:** 0.9fr / 1.1fr for sections with the intro beside the content.
- **Card grids:** 2 columns (records/never) or 3 columns (plans, facts) at a 20px gap, collapsing to 1 column at 900px.
- **Pipeline:** 4 steps joined by a 1px Graphite rail. It drops to 2 columns at 1080px and 1 column (no rail) at 620px.
- **Breakpoints:** 1080px (nav → menu, hero stacks), 900px (grids collapse), 620px (mobile type, full-width hero buttons, tables become labelled cards).
- **Rhythm:** card padding 24px (20–40px fluid on large cards), list rows 12–24px, 56px from intro to content.
- No section numbers and no eyebrows. The order of sections tells the reader nothing.

## Elevation & Depth

The system is flat. No element casts a drop or elevation shadow. Depth comes only from tonal stacking: Abyssal Ink field → Tissue band → Bone canvas → White card. Inside a card, structure comes from 1px Lichen hairlines and a Bone inset footer strip. The 3D room overlay is the one place that needs separation over imagery. There, controls sit on translucent Abyssal Ink plates and map pins carry a 3px white ring. These are outlines against a photographic render, not elevation.

### Named Rules
**The Tone-Not-Shadow Rule.** To lift something, put it on a lighter tone (white on bone, white on ink). Never add a `box-shadow` for depth.

## Shapes

Soft rectangles on a small radius set:
- **Small** (8px): buttons, inputs, the lime arrow square, menu items, the skip link.
- **Nav** (12px): header nav pills, the mobile menu trigger, code snippets, the incident photo, nested tables.
- **Card** (20px): cards, panels, plan cards, the CTG chart, fact cards.
- **Pill** (9999px): status chips, seal chips, gap chips, the pipeline step counter, the progress bar.

Corners nest: the 40px lime square at 8px sits inside the 48px button at 8px with 4px padding. Hairlines are always 1px. 6px dot markers mark states in tables and fact cards. Chevrons are drawn with a 1.5px border on a rotated 7px square, not with glyphs.

## Components

### Buttons
Small, uppercase and quiet. The primary button carries the only lime on the page.
- **Shape:** gently rounded (8px), min-height 48px, label type at 13px.
- **Primary (link):** Abyssal Ink fill with a white label, padded 4px 4px 4px 20px. It ends in a 40px lime square with an ink arrow. On hover the fill goes to Ink Hover and the arrow nudges 3px right. Active presses it 1px down.
- **Primary on dark:** White fill with an ink label and the same lime arrow square. Hover goes to Frost.
- **Secondary / ghost:** Transparent with a 1px Graphite outline. Hover inverts to an Ink fill with white text. On dark it uses a Line Deep Strong outline and inverts to white.
- **Small:** 38px high with 0 14px padding and no arrow square. Used for in-panel actions.
- **Disabled:** 45% opacity, not-allowed cursor, no hover change.

### Chips
- **Status chip:** pill, 28px, 1px Lichen outline, Graphite label. The ok/fail/warn states take the teal/red/amber wash, line and text.
- **Seal chip:** pill, 26px. Verified teal by default, red when failed, and a transparent Lichen outline while pending. It is the one animated element: when verification finishes it settles in from a 3px blur over 0.7s, staggered. The animation is skipped under reduced motion.
- **Gap chip / planned pill:** amber wash, amber text.

### Cards / Containers
- **Corner Style:** 20px.
- **Background:** Card White on Bone, Tissue or Abyssal Ink.
- **Shadow Strategy:** none (see Elevation & Depth).
- **Border:** none on the card; internal rows divide with 1px Lichen.
- **Internal Padding:** 24px (16px on mobile); large cards use clamp 24–40px.

### Inputs / Fields
- **Style:** 44px high, 8px radius, 1px Graphite border, white fill, 15px text. Number inputs use mono tabular numerals, max 120px wide.
- **Hover / Focus:** the border goes to Ink. Focus adds a 2px Ink outline at a 2px offset.
- **Checkbox:** native, 18px, `accent-color` Abyssal Ink.

### Navigation
- **Header:** a 76px (64px mobile) bar on Abyssal Ink that does not stick. The brand mark and wordmark (19px) sit on the left with the nav pills after them; the language switch and CTA sit far right.
- **Nav pills:** uppercase labels in 34px pills (12px radius) with a 1px Graphite outline. Hover inverts to a white fill with ink text.
- **Language switch:** mono 13px. The current language is underlined in white.
- **Mobile (<1080px):** the pills collapse into a `details` menu. The trigger is an outlined pill with a CSS chevron. The panel is a white card with a 20px radius and 8px-radius items that hover to Tissue.
- **Focus:** Ink outline on light ground, Lime outline in dark regions (header, hero, measured, close, footer, room).

### Sealed Ledger Card (signature)
A white incident card on the dark hero. It holds a header (title, mono sub-label, status chip), a 148px photo plate labelled synthetic, and a timeline of sealed entries. Each entry row has a mono time column, a description and a seal chip. A Bone footer strip closes the card. The tamper panel extends the same card language: editing a field re-verifies in the browser, and the verdict row and check table turn red from the edited record onward.

### Ledger Tables
Rows divide with hairlines; the header sits above an Ink rule. State labels are uppercase with a 6px dot: teal for measured, amber for planned, and a hollow outline dot for targets. Under 620px each row becomes a stacked block and each cell carries its own `data-label` caption.

## Do's and Don'ts

### Do:
- **Do** open and close the page on the Abyssal Ink field, and put the reading on Bone White with Tissue alternate bands.
- **Do** keep every weight at 400 and build hierarchy from the type sizes above.
- **Do** route every uppercase label through `var(--label)` and `var(--label-track)` so Korean pages get Pretendard at 0 tracking.
- **Do** keep lime to the 40px arrow square, selection, and focus on dark.
- **Do** use teal, red and amber only for verified, failed and planned, and keep measured facts visibly separate from targets.
- **Do** separate surfaces by tone and 1px hairlines, and keep cards borderless at a 20px radius.
- **Do** use radii only from 8 / 12 / 20 / 9999px.

### Don't:
- **Don't** add box-shadows, gradients or glass blur to page surfaces.
- **Don't** use bold, semibold or any weight other than 400.
- **Don't** use pure black anywhere but the footer.
- **Don't** make the header sticky.
- **Don't** add eyebrows, kickers or section numbers above headings.
- **Don't** use lime as a text colour, section fill, icon colour or state colour.
- **Don't** hard-code the mono family on a label; a monospace space breaks Korean word spacing.
- **Don't** bring back the retired white/navy/teal Canon palette.
