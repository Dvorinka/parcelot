# Parcelot design system

Source of truth: tokens and the brand layer in `apps/web/src/index.css`,
`components/brand.tsx` (knight), `components/glyph.tsx`
(navigation icons), `components/board.tsx` (board), `components/ui.tsx`.

**Approved prototypes.** The owner approved these; match them, do not reinterpret.
Open in a browser, no build needed:

- [prototype/app](../brand/prototype/app/index.html): every screen of the app,
  clickable. Readable source: `app.js`, `style.css`.
- [prototype/landing](../brand/prototype/landing/index.html): the public site.

The prototypes hold sample data and some pretend actions. Port the look and the
interaction, then wire it to the real API or leave the control out.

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

Always use tokens, never raw hex. `ECO_META` in `telemetry.tsx` is grey on purpose:
ecosystems are named, not colour-coded.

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

## Page specs

- **Board, sign-in, navigation (done).** Reference quality. The sidebar closes to
  icons with its button or Ctrl/Cmd+B; the choice is stored in `parcelot-rail` (localStorage compat key).
- **Every page (2026-12-24):** Projects, Vulnerabilities (with One at a time),
  Project detail, Dependencies, Scans, Intelligence, Updates, Agents, Jobs,
  Settings, Notifications, Integrations and SBOM now follow the parcel layout
  and the specs below; remaining gaps are tracked in T-11..T-17, T-29.
- **Vulnerabilities (T-11).** Sentence with live numbers, then one bar: search,
  severity toggles, a Filters menu, removable chips. The table starts above the fold
  at 1440x900. Second mode "One at a time" (`triage`, `triGo`): one card, keys A add
  to plan, R accept the risk, S skip.
- **Project detail (T-12).** The project's own board, zoomed. Beside it: last scan,
  branch, coverage, policy verdict. Then Fixes, Packages, Scans, Automation, Settings.
- **Projects (T-29).** Each repository is a tile holding a small copy of its own map
  (`thumb`); the coral block is its best next upgrade. Reuse `lib/treemap.ts`.
- **Dependencies (T-13).** Blocks by ecosystem act as the filter. Rows show each
  package's versions as segments sized by repositories using them.
- **Scan detail (T-14).** A vertical story: what was read, what could not be read,
  what was found, what changed. Raw artifacts last.
- **Intelligence (T-15).** First: exploited advisories that affect your packages.
  Feeds and scoring are secondary tabs. If no feed is synced, that is the page.
- **Updates and agents (T-16).** An inbox of things waiting for approval, each with
  its diff, risk and Approve/Reject. Workers and tokens move to Settings.
- **Settings and operations (T-17).** Left sub-navigation, one topic per page, no
  stat row. Jobs are lanes on a timeline (`LANES`), failures first.
- **Public site (T-28).** Port `prototype/landing` to a static page.
