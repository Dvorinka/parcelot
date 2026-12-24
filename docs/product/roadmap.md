# Parcelot roadmap

This is the plan agents execute. Task status lives in
[execution-state.json](../development/execution-state.json); the working loop is
[autonomous-loop.md](../development/autonomous-loop.md). Shipped phases 0-10 are
archived in [roadmap-v1.0.md](../archive/roadmap-v1.0.md).

## Where the project stands (audited 2026-12-24)

Build `2.0.0`, schema `0001`..`0059`, 7 binaries, 52 MCP tools. Go unit tests,
the PostgreSQL suites (`store`, `api`, `jobs`), typecheck, lint, format and build
pass. OpenAPI and the Go routes match.

"All phases shipped" was too generous. Using the product with real repositories
found these, fixed on `refresh/parcelot`:

| Problem | Effect |
| --- | --- |
| One platform variant in `Gemfile.lock` discarded the whole file | Rails 5.2.0 reported 0 RubyGems findings; now 197 |
| Dart/Pub was marked "not indexed by OSV" | Every Dart project looked clean |
| `/vulnerabilities` returned before two hooks | The page crashed on every cold load |
| SAML providers never rendered on the login page | SAML users could not start sign-in |
| Dependency index rejected five parsed ecosystems | Filters returned errors |

The lesson for every task below: **green tests did not catch any of these.**
A task is done when it was exercised with real data, not when tests pass.

## Rules for every task

1. Work in ledger order. A task's `needs` must be `completed` first.
2. "Done when" lines are the contract. Every one must be demonstrated.
3. Never weaken a test, gate or acceptance line to finish.
4. New behaviour gets one test that fails without the change.
5. UI work follows [visual-system.md](visual-system.md) and is checked at 1440px
   and 390px, light and dark, with `scripts/dev-seed` data loaded.
6. If a task needs the owner, mark it `blocked_user`, say exactly what is needed,
   and take the next task.

---

## Phase 11 - Trust: never look clean when we are not (v1.1.0)

### T-01 Browser tests in CI
There are no frontend tests, which is how a crashing main page shipped.
- Add `@playwright/test` to `apps/web` (dev dependency), config in
  `apps/web/playwright.config.ts`, tests in `apps/web/e2e/`.
- Start the API on a fresh database, run `scripts/dev-seed`, then for all 15
  routes in `apps/web/src/main.tsx` at 1440 and 390 wide, both themes: load the
  page cold, assert no `pageerror`, no error boundary, no horizontal overflow.
- Add flows: password login; open a finding from `/vulnerabilities`; filter by
  ecosystem; toggle theme; open the command palette; create and revoke a token.
- Add an `e2e` job to `.github/workflows/ci.yml` and `just web-e2e`.
- **Done when:** moving `if (projects.isLoading) return` above the hooks in
  `routes/vulnerabilities.tsx` makes the job fail, and reverting makes it pass.

### T-02 A failed lockfile must not pass as clean
`ci scan` only prints a warning when a lockfile cannot be parsed.
- Record skipped or failed files as structured coverage in the
  `hexu.ciscan.v1` report (additive field) and in the upload payload.
- Exit non-zero when a lockfile fails to parse, unless
  `allow_incomplete: true` is set in `.parcelot.yml` (or legacy `.hexu.yml`).
- Show "Incomplete scan: N files could not be read" on scan detail, project
  detail and the board (`not scanned`/`clean` gains `incomplete`).
- Files: `internal/ciscan/`, `internal/api/handlers_ci_ingest.go`, a new
  migration, `openapi.yaml`, `components/board.tsx`.
- **Done when:** scanning a repository with a corrupt `Gemfile.lock` fails the
  gate, names the file, and the project is not shown as clean.

### T-03 Real-world parser corpus
- Add `scripts/verify-parser-corpus`: download commit-pinned, SHA-256-checked
  lockfiles (pattern: `scripts/real-manifest-matrix.json`) for every ecosystem,
  at least two projects each. Include Bundler multi-platform, NuGet
  `packages.lock.json` with several target frameworks, yarn Classic aliases,
  and a multi-module Maven build.
- Assert package counts against the native tool or a checked-in expected count.
- Known weak spots: yarn Classic alias entries (`name@npm:other@range`) are
  skipped; `apache/maven` `pom.xml` yields 0 packages (modules and
  `dependencyManagement` are not followed). Fix both or report them as coverage
  gaps through T-02.
- **Done when:** the corpus runs in CI weekly and every ecosystem has a
  known-vulnerable fixture that produces at least one finding.

### T-04 Dependencies page must include CI scans
`/dependencies` reads `dependency_occurrences` (inventory snapshots) only, so
repositories added with `ci scan --upload` show 0 packages.
- Make `Store.DependencyIndex` (`internal/store/dependency_index.go`) and the
  project inventory view use the latest default-branch CI scan packages when a
  project has no inventory snapshot. Never count a package twice.
- **Done when:** after `scripts/dev-seed`, `/dependencies` lists the seeded
  packages and ecosystem filters work, with a `dbtest` for both sources.

### T-05 Explain scans that do not count
Uploads from a branch other than the default succeed but leave the project
"not scanned", with no explanation (detached tags always hit this).
- Print it in the CLI after upload, return it in the ingest response, and show
  "Latest scan is from branch X; posture follows Y" on the project page.
- **Done when:** uploading a tag checkout tells the user why and what to do.

### T-06 Runtime verification in CI
`scripts/verify --runtime` (sandbox probes, live API and workers) is manual.
- Add a nightly and release-tag workflow. Fail if a probe is skipped.
- **Done when:** a green scheduled run exists and is linked in the ledger.

---

## Phase 12 - Installable by anyone (v1.2.0)

### T-07 Publish images
No image is published and Helm `image.repository` is empty, so every install
builds from source.
- Release workflow on `v*` tags: multi-arch (amd64, arm64) images for api,
  scan-worker, update-worker, agent-worker to GHCR, with SBOM and provenance.
- Point Helm and production Compose at them by default.
- **Done when:** `helm install` and `docker compose up` work without a checkout.

### T-08 Publish binaries
Every GitHub release has zero assets.
- Attach CLI, workers and MCP server for linux/darwin amd64+arm64, plus
  `SHA256SUMS` and a signature. Make `action.yml` download the binary.
- **Done when:** the README install command works on a clean machine.

### T-09 First-run setup
- Replace the four-link checklist card on the overview with a guided flow:
  connect a provider, choose repositories, first scan, sync feeds. Each step
  shows live state and completes itself. The calm knight sits beside it.
- Quick scan needs no worker; make it the default first scan.
- **Done when:** a new install reaches real findings in under five minutes
  without reading docs, proven by an e2e test.

### T-10 Version consistency
- `scripts/check-version` compares `internal/buildinfo`, `apps/web/package.json`,
  `deployments/api.Dockerfile`, Helm `appVersion`, the newest migration and
  README. Run it from `scripts/verify`. Node is 24 in CI and 26 in the Dockerfile; pin one.
- **Done when:** changing any one of them alone fails verification.

---

## Phase 13 - Every page as good as the overview (v1.3.0)

The board, sign-in, navigation and shared primitives are redesigned. The pages below
inherit the theme but keep their old layouts. The owner approved a clickable
prototype of every page (`docs/brand/prototype/app/index.html`): open it first and
match it. Specs are in [visual-system.md](visual-system.md#page-specs). One task per page; each is done
when it matches its spec, passes T-01, and has before/after screenshots in the PR.

- **T-11 Vulnerabilities:** one filter bar instead of seven dropdowns.
- **T-12 Project detail:** the repository's own board and history.
- **T-13 Dependencies:** ecosystem blocks and version sprawl.
- **T-14 Scan detail:** a readable story of what ran and what it could not read.
- **T-15 Intelligence:** lead with what is exploited and affects you.
- **T-16 Updates and agents:** one approval inbox.
- **T-17 Settings, integrations, notifications, jobs:** split long pages, fix hierarchy.
- **T-29 Projects:** one tile per repository, holding a small copy of its own map.
- **T-18 Accessibility:** axe in the e2e run with zero serious issues; full
  keyboard use; focus trapped and restored in `SlideDrawer`.
- **T-19 CSS cleanup:** `index.css` is 3,400 lines with dead classes from the
  old look (`posture-*`, `tm-*`). Delete unused rules, merge `brand.css` in.
  Done when no selector is unused and no page changes visually.

---

## Phase 14 - Fixes that finish the job (v1.4.0)

### T-20 Regenerate more lockfiles
`RegenCommands` (`internal/remediation/lockfile.go`) has no Bundler, Composer,
NuGet or Pub. nokogiri and rack, the two worst findings in the seed data, cannot
be fixed automatically, so the board links them to the Updates page instead of
putting them on the plan. When this lands, extend `REGEN_FILES` in
`components/board.tsx` (better: return the supported engine from the API).
- Add `bundle lock --update`, `composer update --with-dependencies --no-install
  --no-scripts`, `dotnet restore --force-evaluate`, `dart pub upgrade`, run only
  in the isolated update worker. Never run install scripts.
- **Done when:** each opens a correct draft PR against a fixture repository.

### T-21 Bitbucket and Azure DevOps writes
Both return `409 provider_write_unsupported`.
- Implement the interfaces in `internal/provider/write.go` using
  `gitlab_write.go` as the model. Cloud and Data Center differ for Bitbucket.
- **Done when:** fix PR, issue (where the host has issues) and commit status
  work against recorded fixtures, and the README table says so.

### T-22 Missing controls in the UI
Working endpoints with no button: publish policy gate
(`POST /projects/{id}/policy/publish-gate`), disable a scan worker
(`POST /scan-workers/{id}/disable`), take a posture snapshot
(`POST /reports/trends/snapshot`), edit a scan schedule
(`PUT /projects/{id}/scan-schedules/{id}`; confirm, it may be called dynamically).
- **Done when:** each has a control with confirm, error and success states.

### T-23 Split `handlers_automation.go`
2,945 lines mixing PRs, issues, reconcile and formatting. Split by concern in
the same package. No behaviour change.
- **Done when:** no file exceeds 900 lines and `api` dbtests pass untouched.

---

## Phase 15 - Ahead of the field (v2.0.0)

Start only when phases 11-14 are complete.

- **T-24 Ownership:** read `CODEOWNERS`, show an owner on every finding, route
  notifications by owner.
- **T-25 Where it runs:** link image digests to deployments and environments, so
  "is this in production?" sorts the queue.
- **T-26 Incremental monorepo scans:** rescan only workspaces whose lockfiles
  changed; prove identical results to a full scan on the corpus.
- **T-27 Upgrade confidence:** show release age, semver distance and whether the
  same upgrade already merged cleanly in another tracked repository. Facts only,
  no invented score.
- **T-28 Public site and docs:** landing page with the brand, live screenshots
  from seed data, searchable docs.

---

## Phase 16 - Parity follow-ups (shipped in v2.0.0)

Close the parity gaps found while finishing phases 11-15.

### T-30 Production queue context
Extend T-25 from registry digests into the vulnerability queue: propagate the
linked deployment environment onto findings so "is this in production?" can
sort and filter the queue itself.
- Project deployment environments onto `/findings`, `/findings/packages` and
  `/findings/advisories` (or the relevant finding rows), add an environment
  filter and production-first sort in the API, OpenAPI and generated client.
- Add FilterBar/UI controls and seeded Playwright coverage at 1440/390
  ink/paper.
- **Done when:** a finding linked to a production deployment is identifiable,
  filters by environment, and sorts ahead of unknown/development findings in
  API and UI evidence.

### T-31 Confidence facts follow-ups
Close the T-27 follow-ups: Pub release age from the pub.dev package API,
Maven release age when a stable safe API is feasible (otherwise document the
gap honestly), and browser visual/e2e checks for ConfidenceFacts.
- Fetch Pub release timestamps from `https://pub.dev/api/packages/<name>`
  (`versions[].published`) with fake-transport tests; evaluate Maven Central's
  public timestamp API and document any unsupported registry explicitly.
- Browser-test ConfidenceFacts on the board inspector and Updates inbox
  candidate list at 1440/390 in ink/paper, including unknown release/version
  and no-merged wording.
- **Done when:** Pub and Maven coverage or honest documentation are recorded,
  browser checks pass at all four theme/width combinations, and T-27
  ledger/CHANGELOG evidence is updated.

### T-32 Fixture draft-PR proof for lockfile regeneration
T-20's worker tests mock the command runner rather than exercising the full
lockfile-regen path against a fixture repository.
- Add an isolated fixture git repository plus test forge HTTP server that runs
  the real lockfile-regen prepare/PR path for Bundler, Composer, NuGet and Pub,
  asserting exact argv/env, branch/PR creation and that failures open no PR.
- **Done when:** the fixture test drives the real `runLockfileRegen` path end
  to end and passes in CI.

### T-33 Parser corpus and incremental verification
Verify the real-world parser corpus and T-26 incremental monorepo proof on the
integrated branch.
- **Done when:** the parser-corpus workflow is green on the final branch commit
  and the run is recorded in the ledger.

### T-34 Parcelot rebrand and compatibility identifiers
Finish the rebrand across code, CLI/MCP metadata, UI copy, scripts and release
artifacts while keeping existing deployments working through one major version.
- Prefer `PARCELOT_*` environment variables with `HEXU_*` fallback; emit
  `parcelot_*` API/worker/SCIM tokens while accepting legacy `hexu_*`; read
  `.parcelot.yml` before `.hexu.yml`; accept `@parcelot` GitHub commands with
  legacy `@hexu`.
- **Done when:** user-facing text and new identifiers say Parcelot, legacy
  identifiers in the compatibility matrix still work, and affected tests pass.

### T-35 Documentation and deployment rebrand sweep
Bring README, AGENTS.md, all non-archive docs, OpenAPI descriptions, Compose,
Helm and Dockerfiles onto the Parcelot name and `2.0.0` version.
- Document every intentionally preserved compatibility identifier in R-01 and
  keep deployment env vars/version sources consistent with `scripts/check-version`.
- **Done when:** docs/deployment grep is clean outside intentional exceptions,
  and `./scripts/verify` passes.

---

## Needs the owner

### R-01 Rename the technical identifiers
**Owner go-ahead given 2026-12-24.** Done on `refresh/parcelot`: GitHub
repository renamed to `Dvorinka/parcelot`, Go module path
`github.com/dvorinka/parcelot`, `just backend-build` ships `bin/parcelot*` and
keeps `bin/hexu*` symlinks for one major version, and the UI/docs say Parcelot.

**T-34 progress (this branch):** `PARCELOT_*` environment variables are now read
first with `HEXU_*` fallback across `internal/config`, all worker configs, the
CLI, and the MCP server. New API tokens use `parcelot_`, new worker tokens use
`parcelot_scanworker_` / `parcelot_updateworker_` / `parcelot_agentworker_`, and
new SCIM tokens use `parcelot_scim_`; all legacy `hexu_*` prefixes remain
accepted on the wire. `.parcelot.yml` is now the preferred CI config file with
`.hexu.yml` as fallback. User-facing docs, README, `.env.example`, and web UI
strings say Parcelot.

**T-35 progress (this branch):** README, AGENTS.md, CONTRIBUTING.md, all
non-archive docs, OpenAPI descriptions, UI copy, Compose, Helm templates/values
and Dockerfiles now say Parcelot and carry build `2.0.0`; compatibility notes
and fallbacks are documented throughout.

**Intentional compatibility exceptions (do not rename):**
- Stored contract ids (`hexu.*.v1`): `hexu.update.v1`, `hexu.agent.v1`,
  `hexu.ciscan.v1`, `hexu.scan.observations.v1`, `hexu.report.project.v1`, etc.
- Rule ids (`HEXU-*`) and parser contract `hexu-dependency-parser/5`
- Applied migrations (`0001`..`0059`)
- `cmd/hexu*` directory names
- Database identifiers (database name `hexu`, user, table/column names)
- HTTP headers (`X-HEXU-Artifact-SHA256`, `X-Hexu-*` request/response headers)
  and S3 object metadata keys (`X-Amz-Meta-Hexu-Sha256`, `X-Amz-Meta-Hexu-Kind`)
- Cookie names (`hexu_session`, `hexu_saml_state`, `hexu_scim_*`)
- Legacy token prefixes (`hexu_*`, `hexu_scanworker_*`, `hexu_updateworker_*`,
  `hexu_agentworker_*`, `hexu_scim_*`) and the `hxd_` device-code prefix
- Gin context keys (`hexu.user`, `hexu.agent_worker`, etc.)
- MCP tool names (`hexu_*`) - old callers must keep working
- localStorage keys (`hexu-theme`, `hexu-rail`, `hexu-onboarding-dismissed`)
- Default dev credentials and org (`admin@hexu.local`, `hexu-admin-password`, org `hexu`)
- Helm chart directory/template helpers `deployments/helm/hexu/` and
  Compose container, volume, network and service names
- Prometheus metric names (`hexu_*`), the `hexu_jobs` `LISTEN`/`NOTIFY`
  channel, `hexu_event` fields, `hexu.notification.v1` payload contracts and
  SIEM syslog app name `hexu-audit`
- GitHub automation branch prefixes `hexu/security/` and `hexu/deps/`,
  `hexu/security-scan` commit-status contexts, and `<!-- hexu:pr-key:... -->`
  / `<!-- hexu:issue-key:... -->` markers (existing branches/PRs keep working)
- CLI/MCP config and cache paths (`~/.config/hexu*`, `~/.cache/hexu*`)
- GitHub workflow/check names (`hexu-scan.yml`, `hexu-scan`), the `hexu-ci`
  scan-engine identifier recorded in CI reports, and SBOM metadata properties
  (`hexu:*`), deterministic serial namespaces and `hexu-scan-*` filenames

Still open (compatibility window): production migration with backup/rollback,
MCP tool name aliases, Helm chart rename. In separate PRs:
1. Module path and repository name (GitHub redirects the old one). **Done.**
2. Binaries: ship `parcelot*`, keep `hexu*` symlinks for one major version. **Done.**
3. Environment: read `PARCELOT_X`, fall back to `HEXU_X`. **Done (T-34).**
4. New tokens use the new prefix; old prefixes stay valid until they expire. **Done (T-34).**
5. Never rename stored contract ids, rule ids or applied migrations: accept old,
   write new, only on the next major contract version. **Standing rule.**
6. Migrate production with a backup and the rollback in the runbook. **Open.**

### R-02 Agent apply in production
Needs an agent CLI and its credentials in the production worker. Until then
agents only propose changes, and the UI must keep saying so.

### R-03 Name clearance
No name check is recorded for "Parcelot". Check the web, GitHub, npm, PyPI and
domains, then get a trademark search before commercial use. A name check is not legal
clearance.
