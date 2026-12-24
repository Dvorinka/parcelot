# Peel design system

Source of truth: tokens in `apps/web/src/index.css`, brand layer in
`apps/web/src/brand.css`, components in `components/ui.tsx`,
`components/telemetry.tsx`, `components/brand.tsx`, `components/trunk-rings.tsx`.

**Idea.** Peel back bark and you see layers and colour. Rainbow eucalyptus bark
gives the palette, tree rings give the charts, Mandu's vest gives the dark surfaces.

## Tokens

| Token | Light (`paper`) | Dark (`ink`) | Use |
| --- | --- | --- | --- |
| `--bg` | `#edf0ea` lichen | `#1d1522` vest plum | page |
| `--surface` | `#fbfcf9` | `#281d2f` | cards |
| `--text` | `#211827` | `#f7f1e6` | text |
| `--straw` / `--primary` | `#f0c66b` | same | one primary action, active nav, Mandu |
| `--accent` | `#0b6b5f` cambium | `#73d2bd` | links, focus, selection |
| `--sev-*` | crimson, orange, amber, blue, grey | brighter set | severity only |
| `--peel` | hard-edged bark bands | same | rail edge, sign-in, banner |

`.rail`, `.trunk-hero` and `.login-scene` use the dark tokens in both themes; that
constant plum is the brand's signature. Always use tokens, never raw hex.
Ecosystem colours live in `ECO_META` in `telemetry.tsx`; they avoid the severity
hues and must reach 4.5:1 with white text.

**Type.** Bricolage Grotesque (`--font-display`) for headings and big numbers,
Instrument Sans for everything else, IBM Plex Mono only for versions, hashes,
paths and commands. **Shape.** Cards 16px, controls 9px, no shadow on resting
cards. **Motion.** Mandu blinks and flicks his tail; everything else moves only in
response to the user. `prefers-reduced-motion` stops all of it.

## Rules

1. Start each page with a sentence that answers the visitor's question, using
   live numbers. Not a row of four stat boxes.
2. Every chart encodes real data, has a text equivalent, and links to the rows
   behind it.
3. One straw button per view.
4. No instructional filler ("Hover or focus a segment..."). If it needs
   instructions, redesign it.
5. No blended gradients, glows, glass, badges on everything, or uppercase labels.
6. Long lists get one search field and a "Filters" menu, not a wall of selects.
7. States: loading skeleton, empty (Mandu `asleep` and the next action), error
   (what failed, how to retry). Build all three.
8. 390px keeps every feature. Nothing scrolls sideways except wide tables.

## Page specs

- **Overview, sign-in (done).** Reference quality. Copy their hierarchy.
- **Vulnerabilities (T-11).** Sentence, with live numbers: "126 packages need attention; 121 have a
  fix." Below it one bar: search, severity toggles, a Filters menu (ecosystem,
  scope, reachability, repository, source, PR state) and removable chips for
  active filters. Presets move into the menu. The table starts above the fold at
  1440x900. Rows: package, versions as `1.8.1 → 1.19.5`, severity, advisories
  cleared, one action.
- **Project detail (T-12).** The project's own trunk section: rings are its
  lockfiles, arcs are severity. Beside it: last scan, branch, coverage, policy
  verdict. Then tabs: Fixes, Packages, Scans, Automation, Settings.
- **Dependencies (T-13).** Full-width peel by ecosystem as the filter. Rows show
  each package's versions as segments sized by repositories using them, so
  version sprawl is visible without opening anything.
- **Scan detail (T-14).** A vertical story: what was read, what could not be read,
  what was found, what changed since the last scan. Raw artifacts last.
- **Intelligence (T-15).** First: exploited advisories that affect your packages,
  with where. Feeds and scoring policy become secondary tabs. If no feed is
  synced, that is the page.
- **Updates and agents (T-16).** An inbox of things waiting for approval, each
  with its diff, risk and Approve/Reject. Workers and tokens move to Settings.
- **Settings and operations (T-17).** Left sub-navigation, one topic per page,
  no stat row. Jobs lead with failures and what to do about them.
