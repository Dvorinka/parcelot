# Shield adoption demo fixture

`malicious-feed.json` is a real `parcelot.shield.feeds.v1` feed that marks
`npm` package `evil-fixture@1.0.0` as malicious (`MAL-2026-0001`).
`fixture-package/package.json` is the matching fixture package manifest whose
`postinstall` hook would create `PWNED` if a package manager were allowed to
run it.

The adoption quickstart (`scripts/adoption-quickstart`) uses a fake `npm`
binary in a clean `HOME`, runs `parcelot shield` with a local policy pointing
at this feed, and asserts:

1. the install exits `6` before the fake `npm` runs;
2. no marker file is created by the package manager;
3. the blocked decision is recorded locally and posted to the control plane;
4. `/api/v1/shield/events`, `/api/v1/packages/risk` and the CLI return the
   same decision and package data.

Package code is never executed by Parcelot or by this demo.
