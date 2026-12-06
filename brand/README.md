# Kontor brand

This folder holds Kontor's logo, colours and type, two alternative logo
concepts, and two mascot sketches. Everything here is a first draft for the
project's own use. Nothing has been checked for trademarks yet (see the end).

`make.py` draws every SVG from plain strokes, so the logos need no font.
Run it from the repository root after changing a drawing:

```text
python3 brand/make.py
```

It also copies the favicon and lockups that the docs book uses into
`docs/theme` and `docs/src/images`, and renders PNG copies when
`rsvg-convert` is installed.

## The name

A *Kontor* was a trading post of the Hanseatic League: a walled compound
that merchants ran in a foreign city, such as the Steelyard in London or
Bryggen in Bergen. The merchants kept their goods in a place they did not
rule, under their own laws, seals and ledgers. In German and the
Scandinavian languages the word now means *office*. It comes from the French
*comptoir*, a counting table.

That is what Kontor the database does with data: it keeps your data on
machines you do not control, under your own keys, with a ledger nobody can
quietly rewrite.

## Tagline

**Keep it anywhere. Only you can read it.**

"You" means the members of a domain, on their own devices. Use the tagline
where there is room for one line; never stretch it into a promise the
[security page](../docs/src/security.md) does not support.

## Logo

| File | Use |
|------|-----|
| `logo/lockup.svg`, `logo/lockup-dark.svg` | The mark and the name, on light and dark grounds. The default logo. |
| `logo/mark.svg`, `logo/mark-dark.svg`, `logo/mark-seal.svg` | The mark alone, in ink, paper or seal red. |
| `logo/seal.svg` | The mark pressed into a wax seal. For stickers, badges and avatars. |
| `logo/app-icon.svg`, `logo/app-icon-dark.svg`, `logo/*.png` | App and home-screen icons. |
| `logo/favicon.svg` | Browser tabs. It switches colour with the system theme. |
| `logo/wordmark.svg`, `logo/wordmark-dark.svg` | The name alone, where the mark already appears nearby. |

**The mark** is a merchant's mark in the shape of a K. Hanseatic merchants
signed their goods with such marks: a staff with strokes on it, cut into
seals and painted on crates. This one has a yard across the top, as on the
mast of a cog, and a ring at the foot, which also makes it a key.

**The seal** presses the mark into red wax. Kontor's SQL says
`SEALED BY SUBJECT`: rows sealed under a person's own keys.

**The wordmark** is drawn from straight strokes and circles, with the same
weight as the mark.

Rules:

- Leave clear space around the logo of at least the height of the ring.
- Do not recolour the mark outside the palette, outline it, add shadows, or
  set the name in another typeface beside it.
- The mark alone must be at least 16 px tall; the lockup at least 24 px.

### Alternative concepts

Two other directions, kept for comparison:

- `concepts/b-ledger.svg`, **Ledger.** A K built from log entries: the staff
  is a stack of pages, the arms two chained entries, the red dot a witness's
  cosignature.
- `concepts/c-keyhole.svg`, **Keyhole.** The wordmark alone, with the first
  O as a keyhole. Clear but common in security products.

The merchant's mark was chosen because it comes from the name's own history
and does not look like other security brands' padlocks, shields and keys.

## Colour

| Name | Hex | Use |
|------|-----|-----|
| Ink | `#16191E` | Text and the mark on light grounds |
| Paper | `#FBFAF7` | Light background; text on dark grounds |
| Seal red | `#C0392B` | The accent: the mark, the seal, one key action per page |
| Harbour | `#1E6370` | Links, charts, secondary blocks |
| Mist | `#E4ECEB` | Panels, table headers, quiet fills |
| Night | `#0F1215` | Dark background |
| Seal red on night | `#E0564A` | The accent on dark grounds |

White on seal red and white on harbour both pass WCAG AA for normal text.
Use seal red sparingly: one red thing per screen reads as a seal; many read
as alarms.

## Type

- **IBM Plex Sans** for headings and text, **IBM Plex Mono** for code and
  terminal output. Both are free under the SIL Open Font License, and from
  an engineering company's own type family, which suits a database.
- Headings in Plex Sans SemiBold, sentence case. No all-caps labels.
- The docs book keeps mdBook's bundled fonts so that it needs no external
  requests.

## Voice

Kontor's writing is plain, exact and honest about limits. The docs already
set the tone:

- Say what the system does, then what it does not. Every claim has a page in
  the docs that backs it.
- Short sentences, active verbs, no jargon without a definition.
- No superlatives ("unbreakable", "military-grade", "zero-trust"), no fear.
- Status is stated, not hidden: v0.1.0 is a preview, and no one outside the
  project has reviewed it.

## Mascot

Two sketches, in `mascot/`. Neither is final art: see
[`mascot/brief.md`](mascot/brief.md) for the brief to an illustrator.

- **The hermit crab** lives in a shell it does not own and carries its own
  protection, as Kontor lives on hardware it does not trust. Its shell bears
  the seal.
- **The harbour seal** balances a wax seal on its nose: a pun on sealed
  data, and a nod to the Hanseatic harbours.

## Product sheet

`product-sheet.html` is a one-page sheet for prospects and partners: the
tagline, the three parties, four guarantees, a code sample, honest status and
the roadmap. It is self-contained apart from Google Fonts, prints on one page
or two, and has a placeholder for contact details.

## Before using any of this in public

- **Trademarks.** "Kontor" is a common word in German and the Scandinavian
  languages, and other companies may use it, in software too. Search the
  trademark registers (USPTO, EUIPO, WIPO) in the relevant classes, usually 9
  and 42, before public launch, and ask a lawyer. This has not been done.
- **Domains and handles.** Check which domain names and social media
  handles are free.
- **The mark.** Have a designer check it against existing marks. A K with a
  ring is a simple shape and may resemble others.
