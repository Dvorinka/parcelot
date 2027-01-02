# Parcelot design system

Source of truth: tokens and the brand layer in `apps/web/src/index.css`,
[`apps/web/src/components/brand.tsx`](../../apps/web/src/components/brand.tsx) (knight), [`apps/web/src/components/glyph.tsx`](../../apps/web/src/components/glyph.tsx) (navigation icons),
[`apps/web/src/components/board.tsx`](../../apps/web/src/components/board.tsx) (board), [`apps/web/src/components/parcel.tsx`](../../apps/web/src/components/parcel.tsx) (parcel layout
primitives), and [`apps/web/src/components/ui.tsx`](../../apps/web/src/components/ui.tsx).

## Tokens

| Token | Light (`paper`) | Dark (`ink`, default) | Use |
| --- | --- | --- | --- |
| `--bg` | `#d8dadf` | `#1c1e22` | page |
| `--surface`, `-2`, `-3` | `#f4f5f6` ... | `#26292f` ... | parcels |
| `--text`, `-2`, `-3` | `#1c1e22` ... | `#edeef0` ... | text |
| `--invert`, `--on-invert` | charcoal | off-white | active nav, plan dock, target version |
| `--coral`, `--on-coral` | `#ff5a50`, `#1c1e22` | same | the one next action |
| `--err` | `#b8261d` | `#ff7f77` | errors, as text |
| `--sev-*`, `--on-*` | dark is worse | bright is worse | severity shade and its text |

Always use tokens, never raw hex in views. `ECO_META` in [`apps/web/src/components/telemetry.tsx`](../../apps/web/src/components/telemetry.tsx) is
grey on purpose: ecosystems are named, not colour-coded.

## Rules

1. **Coral marks one thing per screen: the next action.** Never severity, never
   decoration. `btn-next` is the class. Other main buttons use `btn-primary`.
2. **Severity is contrast**, plus a four-block meter (`<Severity>`). Never a hue.
3. Surfaces are parcels: 6px gaps, 2-3px corners, no shadow, no gradient, no glass.
4. Start each page with a sentence that answers the visitor's question, with live
   numbers. Not a row of four stat boxes.
5. Instrument Sans for everything; IBM Plex Mono only for versions, hashes, paths
   and commands. Headings 650, tracking -0.02em to -0.055em as they grow.
6. Navigation icons are cut from rectangles on a 16px grid (`Glyph`). Lucide stays
   for small inline controls.
7. Every chart encodes real data, has a text equivalent, and links to its rows.
8. No filler instructions, uppercase labels, or badges on everything.
9. Long lists get one search field and a Filters menu, not a wall of selects.
10. Build loading, empty and error states. Empty uses the calm knight.
11. 390px keeps every feature. Nothing scrolls sideways except wide tables.
12. Motion answers the user: blocks move on zoom, the knight on hover.
    `prefers-reduced-motion` stops all of it.

## Shipped pages (v2.0.x)

- **Board, sign-in, navigation.** Collapsible sidebar (`Ctrl/Cmd+B`, stored in
  `parcelot-rail`). Impact-sized treemap with factual upgrade confidence in the
  inspector panel.
- **Projects.** One tile per repository carrying a 160x100 `MiniMap` of its own
  board; the coral block marks its best next upgrade.
- **Project detail.** Zoomed repository board beside Latest scan (status,
  branch, coverage, critical/high, policy verdict), followed by Fixes, Packages,
  Scans, Automation, and Settings tabs plus PR gate publishing.
- **Vulnerabilities.** Live-number sentence, one filter bar (search, severity
  toggles, Filters menu with ecosystem, scope, reachability, owner, deployment
  environment, sort, presets, removable chips), and keyboard One at a time
  triage (`A` add to plan, `R` accept risk, `S` skip).
- **Dependencies.** Ecosystem blocks filter grouped package rows; version
  segments scale with how many repositories install each version.
- **Package risk and Shield.** `/packages/risk` answers one PURL's risk with
  recorded signals, evidence, versions and repositories plus registry gaps;
  `/shield` lists install-gate decisions with one search bar and decision
  counts; the Board lens `Risky packages` renders active risk signals as a
  severity-shaded treemap. Incomplete exception: the `/shield` page focuses on
  decision events; policy and exception editing remains CLI/API in this slice.
- **Scan detail.** Four-step story (what was read, what could not be read, what
  was found, what changed since the prior scan) with raw artifacts last.
- **Intelligence.** Leads with exploited advisories matching your packages; when
  no feed is synced, the ordered feed setup grid owns the page.
- **Updates and agents.** Approval inboxes showing diffs, risk context, upgrade
  confidence facts, and Approve/Reject actions; Planning, Workers, History, and
  Tasks live in secondary tabs.
- **Settings, integrations, notifications, jobs.** Shared left sub-navigation
  with one topic per section; Jobs renders lanes on a timeline with worker
  drain/enable/disable controls.
- **Public site and docs.** Interactive landing page at `/welcome` (with the
  live screenshot gallery and lightbox) and offline-searchable documentation at
  `/docs` built directly from repository markdown.
- **Accessibility.** Axe-checked in CI with zero serious/critical violations,
  trapped/restored focus in drawers and the command palette, and full keyboard
  navigation.
