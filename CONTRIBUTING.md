# Contributing to Parcelot

Parcelot is source-available (FSL-1.1-ALv2), self-hosted, and evidence-driven. Contributions must
preserve one core rule: never present unimplemented behavior, synthetic findings,
or skipped checks as real evidence.

## Repository Layout

| Path | Contents |
| --- | --- |
| `cmd/` | Seven entrypoints: `parcelot-api`, `parcelot`, `parcelot-scan-worker`, `parcelot-update-worker`, `parcelot-agent-worker`, `parcelot-sandbox`, `parcelot-mcp` |
| `internal/` | Control-plane API, store, parsers, contracts, provider clients, intelligence mirrors, notifications, policy, and worker runtimes |
| `migrations/` | Immutable forward-only PostgreSQL goose migrations (`0001`..`0060`) |
| `apps/web/` | React 19 + Vite + TypeScript + Tailwind v4 web console, public `/welcome` landing page, and offline `/docs` reader |
| `deployments/` | Dockerfiles, Compose overlays, systemd units, and the Helm chart |
| `openapi.yaml` | Single source of truth for HTTP API types (generated into `apps/web/src/lib/api.gen.ts`) |
| `docs/` | Product, architecture, integration, operations, and development documentation |
| `scripts/` | Verification, version consistency, parser corpus, seeding, and tool provisioning scripts |

## Prerequisites

- Go 1.27+
- Node 24+ and pnpm 12+
- PostgreSQL 16+ (via Docker Compose or local install)
- Docker (for Compose and runtime verification)
- `just` (optional convenience runner)

## Local Setup

```sh
cp .env.example .env
just compose-up    # PostgreSQL on localhost:15432
just web-install
just api           # http://localhost:18080
just web           # http://localhost:5173
```

To seed real scan findings from public repositories at pinned historical tags:

```sh
PARCELOT_EMAIL=admin@parcelot.local PARCELOT_PASSWORD=parcelot-admin-password \
  scripts/dev-seed http://localhost:18080
```

## Verification Gates

Run the gates that match your change:

```sh
just test                  # Go tests/vet + web typecheck/lint/build
just backend-dbtest        # PostgreSQL -race -tags=dbtest suite (isolated DB)
just web-e2e               # Playwright browser suite (desktop + mobile)
./scripts/verify           # Static gate: fmt, OpenAPI freshness, version, shellcheck, actionlint, golangci-lint, tests, build
./scripts/verify --runtime # Full gate: sandbox probes, live API, scanners, workers, CLI, object store, HA scheduling
```

When changing `openapi.yaml`, regenerate the TypeScript client with
`just web-generate` and commit both files together. When changing version pins,
run `./scripts/check-version` to keep `internal/buildinfo`, `apps/web/package.json`,
`deployments/api.Dockerfile`, Helm `Chart.yaml`, `docker-compose.prod.yml`,
`README.md`, and Node versions aligned.

## Architectural Invariants

- **Isolated execution:** Never execute repository code, package managers,
  scanners, Renovate, or remediation agents inside `parcelot-api`.
- **Immutable evidence:** Preserve raw/normalized artifacts, SHA-256 digests,
  source paths, and honest exit/coverage semantics. Failed lockfiles must never
  pass as clean.
- **Forward-only migrations:** Never edit an applied SQL migration. Add the next
  numbered migration file under `migrations/`.
- **No synthetic data or dead controls:** Unfinished surfaces remain explicit
  instead of showing fake rows or inert buttons.
- **UI & accessibility:** Follow [docs/product/visual-system.md](docs/product/visual-system.md).
  Verify frontend changes at 1440px and 390px in both Ink and Paper themes with
  zero horizontal overflow and zero serious/critical axe violations.
- **Zero leaked secrets:** Never commit `.env` files, tokens, PEM keys, or real
  provider credentials.

## Pull Requests

1. Branch from an up-to-date `main` and keep changes focused on one problem.
2. Include tests that fail without the fix when changing behavior.
3. Run the verification gates above and report measured results plus any
   unverified surfaces honestly.
4. Keep commits focused with clear messages explaining *why* the change exists.
5. Do not update `docs/development/execution-state.json` or `CHANGELOG.md` for
   unrelated tasks; include entries only for changes in your PR.

## License

By contributing to Parcelot, you agree that your contributions will be licensed
under FSL-1.1-ALv2 (see [LICENSE](LICENSE) and [LICENSING.md](LICENSING.md)) and
that you grant TDvorak a perpetual, worldwide, royalty-free, irrevocable license
to relicense your contribution under the commercial license.
