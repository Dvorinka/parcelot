# Adoption kit: scan, shield and install-gate snippets

Date: 2026-12-31. Status: implemented (P22-08).

This kit gives a team the shortest path from zero to Parcelot protection in
repositories and developer machines without synthetic data or hidden state.

## 1. Clean-HOME quickstart (verified in CI runtime gate)

```sh
# start PostgreSQL and the API first (local development defaults)
just compose-up
just api

# in another terminal:
PARCELOT_URL=http://127.0.0.1:18080 \
PARCELOT_EMAIL=admin@parcelot.local \
PARCELOT_PASSWORD=parcelot-admin-password \
scripts/adoption-quickstart
```

The script uses a temporary `HOME`/`XDG_CONFIG_HOME`, logs in through
`POST /api/v1/auth/token`, verifies `/healthz`, `/api/v1/meta`,
`/api/v1/packages/risk` and `/api/v1/shield/events` (via CLI JSON parity),
then runs `parcelot shield` with the demo feed in
`examples/adoption/shield-demo/malicious-feed.json`. It asserts:

- `parcelot shield npm install evil-fixture@1.0.0` exits `6` before the fake
  `npm` binary runs;
- the marker file the fake `npm` would create does not exist;
- the local JSONL audit and `GET /api/v1/shield/events` contain the blocked
  `pkg.malware.feed` decision with `source=local-feed`;
- no package code executes.

`./scripts/verify --runtime` runs the same quickstart against its temporary
API on a fresh database.

## 2. GitHub Action: install gate

Composite action: [`integrations/github-actions/shield/action.yml`](../../integrations/github-actions/shield/action.yml).

```yaml
name: dependency-install
on: pull_request

jobs:
  install-gated:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: Dvorinka/parcelot/integrations/github-actions/shield@main
        with:
          manager: npm
          args: install
          policy: .parcelot-shield.json
          feed: ./malicious-feed.json
          api-url: ${{ vars.PARCELOT_URL }}
          token: ${{ secrets.PARCELOT_TOKEN }}
```

Set `offline: "true"` to forbid control-plane calls, or `fail-open: "true"`
only when you explicitly accept uncached installs during an outage. The
default is fail-closed. Exit code `6` blocks the job before the manager runs.

The repository-level scan action (`action.yml` at the repository root) remains
available for `parcelot ci scan` (see [ci-cd.md](ci-cd.md)).

## 3. Pre-commit hook

The repository ships `.pre-commit-hooks.yaml`. Add to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/Dvorinka/parcelot
    rev: v2.3.1
    hooks:
      - id: parcelot-ci-scan
```

The hook runs `scripts/pre-commit-parcelot`, which executes an offline
`parcelot ci scan . --fail-on high --step-summary=false --quiet` scan and fails
the commit on high or critical findings. Install the `parcelot` binary first or
set `PARCELOT_BIN=/path/to/parcelot`; override the threshold with
`PARCELOT_PRECOMMIT_FAIL_ON=medium`.

## 4. CI snippets

GitHub Actions scan:

```yaml
- uses: Dvorinka/parcelot@main
  with:
    fail-on: "high"
    sarif: "parcelot.sarif"
    sbom: "parcelot.cdx.json"
    upload: "true"
    url: ${{ vars.PARCELOT_URL }}
    token: ${{ secrets.PARCELOT_TOKEN }}
```

GitLab CI scan:

```yaml
parcelot_scan:
  image:
    name: ghcr.io/dvorinka/parcelot-ci:2.3.1
    entrypoint: [""]
  script:
    - parcelot ci scan . --fail-on high --json parcelot-report.json --sbom parcelot.cdx.json
  artifacts:
    when: always
    paths: [parcelot-report.json, parcelot.cdx.json]
```

Shield guard for a single install command in any CI:

```sh
curl -fsSL https://github.com/Dvorinka/parcelot/releases/latest/download/install.sh | sh
parcelot shield --policy .parcelot-shield.json --offline npm ci
```

## 5. Compose and Docker examples

- Local development stack: `deployments/docker-compose.yml` (PostgreSQL + API
  with the embedded console).
- Adoption demo stack: [`examples/adoption/docker-compose.yml`](../../examples/adoption/docker-compose.yml)
  runs PostgreSQL + `ghcr.io/dvorinka/parcelot-api:2.3.1` and a one-shot
  `shield-demo` service built from `deployments/ci.Dockerfile`:

```sh
docker compose -f examples/adoption/docker-compose.yml up -d postgres parcelot-api
docker compose -f examples/adoption/docker-compose.yml --profile shield-demo run --rm shield-demo
```

The `shield-demo` service is expected to exit `6` because
`examples/adoption/shield-demo/malicious-feed.json` marks `evil-fixture@1.0.0`
as malicious; the CI image contains only the CLI and runs no package code.

## 6. Demo fixture

[`examples/adoption/shield-demo/`](../../examples/adoption/shield-demo/README.md)
contains:

- `malicious-feed.json` - a real `parcelot.shield.feeds.v1` document;
- `policy.json` - fail-closed local policy pointing at the feed;
- `fixture-package/package.json` - matching package manifest whose
  `postinstall` hook would create `PWNED` if executed.

Package code is never run by Parcelot or by the demo.

## Limits

- `parcelot shield` wraps manager install commands; it does not intercept
  transitive resolution inside the registry HTTP client.
- The GitHub Action downloads the release archive and verifies `SHA256SUMS`;
  signed Sigstore verification remains a release-workflow check.
- The pre-commit hook is an offline repository scan, not a replacement for the
  install gate; use both for dependency and secret coverage.
