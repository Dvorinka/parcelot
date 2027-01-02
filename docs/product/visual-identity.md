# Parcelot identity

**Name.** A parcel is a plot of land; a lot is a plot of land. The product maps
every dependency to its place. Written "Parcelot", one capital.

**Line.** Every dependency in its place. The one upgrade to do next, in coral.

**The knight.** A chess knight cut into plots, the same way the board cuts your
packages. One plot is coral: the move to make next. Where there is nothing to do
(empty lists, a clean fleet) the knight has no coral (`<Knight calm />`).

**It moves.** The pieces slide away from the cursor on the landing page, on
sign-in and in the navigation. The pointer is tracked in the nearest
`data-knight-field` ancestor. Touch and `prefers-reduced-motion` get a still mark.

**Assets** (`docs/brand/`): [`docs/brand/mark.svg`](../brand/mark.svg), [`docs/brand/mark-on-dark.svg`](../brand/mark-on-dark.svg), [`docs/brand/icon.svg`](../brand/icon.svg) and
[`docs/brand/icon-512.png`](../brand/icon-512.png) (app icon, avatar), [`docs/brand/banner.png`](../brand/banner.png) (README, social). The geometry in
`apps/web/src/components/brand.tsx` is the source; export from it, do not redraw.
Below 24px use the four-piece version (`BrandMark` does this itself). Clear space is
one eye on each side. Never recolour the coral piece, round the cuts, or add effects.

**Type.** Instrument Sans only. The wordmark is weight 700 at -0.045em.

**Voice.** Plain and specific. Lead with the number or the action: "Moving 1.8.1
to 1.19.5 clears 47 advisories." No hype, no slogans in the product, no
exclamation marks, no emojis.
