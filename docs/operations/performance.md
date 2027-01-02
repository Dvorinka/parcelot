# Performance tuning

The measured bottlenecks in Parcelot are intelligence sync/matching, dependency
ingestion, job wakeup latency, and payload transfer. This guide covers the
knobs that exist today; every value below is validated at startup in
`internal/config` unless noted. All variables use the `PARCELOT_*` namespace.

## Local OSV mirror (`PARCELOT_OSV_MIRROR_ECOSYSTEMS`)

The streaming OSV mirror (migration `0043`, `internal/osvmirror`) avoids
per-scan OSV API calls for quick scans and keeps matching local:

- Set `PARCELOT_OSV_MIRROR_ECOSYSTEMS` to the ecosystems you parse:
  `npm,pypi,go,maven,cargo,rubygems,composer,githubactions,nuget,pub`
  (aliases like `golang`/`gem` are normalized). Empty disables the mirror
  entirely - leave it unset on small installs.
- Full refresh streams each ecosystem's `all.zip` via HTTP range requests
  (no scratch disk, bounded memory); incremental sync applies only
  `modified_id.csv` deltas newer than the stored cursor.
- Tune cadence with `PARCELOT_OSV_MIRROR_INTERVAL` (validated 5m-24h) and
  `PARCELOT_OSV_MIRROR_FULL_REFRESH` (24h-30d);
  `PARCELOT_OSV_MIRROR_URL` can point at a local mirror/`file://` source for
  offline hosts. Watch `GET /api/v1/intelligence/osv-mirror` for cursor
  lag.

## Job queue: `LISTEN`/`NOTIFY` + lease fencing

- Job runners wake immediately on PostgreSQL `NOTIFY parcelot_jobs`
  (`internal/store/jobs.go`, `internal/jobs/runner.go`) instead of waiting
  for the poll tick; `PARCELOT_JOB_POLL_INTERVAL` remains as a fallback if the
  `LISTEN` connection drops.
- Lease fencing: singleton scheduler work runs only on the replica holding
  `control_plane_leases`; tune `PARCELOT_SCHEDULER_LEASE_TTL` (3s-5m, default
  15s), `PARCELOT_JOB_LEASE_TTL` (10s-30m, default 2m), and
  `PARCELOT_WORKER_STALE_AFTER` (15s-30m, default 90s) together - stale-after
  must exceed heartbeat intervals on your slowest workers.
- `PARCELOT_JOB_CONCURRENCY` (1-32) sizes in-process orchestration workers per
  replica. Claiming uses `FOR UPDATE SKIP LOCKED`, so more replicas scale
  linearly until PostgreSQL saturates.

## Low-resource profile

Set `PARCELOT_LOW_RESOURCE=true` for single-node, homelab, or 2-core/2 GB
deployments. It lowers the default in-process orchestration concurrency to 1
and the default `PARCELOT_DB_MAX_CONNS` pool to 8; explicit `PARCELOT_JOB_CONCURRENCY`
and `PARCELOT_DB_MAX_CONNS` values still win. Pair it with one external worker
slot per host, a bounded OSV mirror (or no mirror), and
`PARCELOT_OFFLINE_MODE=true` where no public egress exists.

### Measured 2-core / 2 GiB fixture

`scripts/bench-low-resource` (also `just bench-low-resource`) generates the
deterministic 200-package offline fixture and runs 7 measured scans (plus one
discarded warm-up) inside `systemd-run --user --scope -p MemoryMax=2G
-p CPUQuota=200%` with `PARCELOT_LOW_RESOURCE=true`. Checked-in baseline in
[low-resource-baseline.json](low-resource-baseline.json) (2026-12-31, local
host, limits enforced):

| Metric | p50 | p95 | max |
| --- | ---: | ---: | ---: |
| CLI scan wall time (200 packages, offline) | 35.502 ms | 37.726 ms | 37.726 ms |
| Peak RSS (per scan child) | 15.88 MiB | 16.01 MiB | 16.01 MiB |
| CPU time (user+sys) | 10.0 ms | 10.0 ms | 10.0 ms |

The scan parsed all 200 packages and wrote a 53,597-byte report under the
2 GiB / 2-core cgroup. The API's low-resource profile was also verified by
`internal/config` tests (job concurrency 1, DB pool 8, explicit overrides win);
the existing board latency fixtures remain in the tables above, including the
published 200-project/100k-finding residual (460.11 ms p50 Board, 367.27 ms p50
portfolio report) rather than a hidden cache.

## Database pool sizing

- `PARCELOT_DB_MAX_CONNS` defaults to 16 and is clamped to 4..64.
- Budget: `sum(replicas x PARCELOT_DB_MAX_CONNS) + workers/admin headroom`
  must stay below PostgreSQL `max_connections`. Example: 3 API replicas x
  16 = 48; keep `max_connections >= 100` for deploys and `pg_dump` bursts.
- Ingestion uses bulk `COPY` for dependency occurrences; composite indexes
  ([`migrations/0039_large_data_indexes.sql`](../../migrations/0039_large_data_indexes.sql)) back portfolio findings/advisories and
  intelligence matching - if match rebuilds lag, check index bloat on
  `intelligence_items`/`scan_findings` before raising the pool.

## Streaming intelligence imports

Mirror syncs (`internal/intel`) stream and batch:
KEV/EPSS/OSV/GHSA/NVD/RustSec/GoVulnDB/OpenSSF-malicious/PyPA archives are
parsed record-by-record with per-entry/per-archive size bounds, fail
closed on malformed counts/duplicates, and rebuild scoped matches
atomically per source. NVD pages the full 119-day window (2,000/page,
6s spacing unauthenticated, 1s with `PARCELOT_INTEL_NVD_API_KEY`) up to
500,000 CVEs per sync; a window that ends before `totalResults` is reached
fails closed and keeps the previous mirror. GHSA keeps the newest 1,000
reviewed advisories by design. Security-news feeds (up to 24 organization-
managed feeds in the console plus up to 16 read-only `PARCELOT_INTEL_NEWS_FEEDS`
entries) are bounded to 8 MiB and 2,000 entries per feed and refresh hourly.
Feed discovery bounds each fetch to 12s within a 30s request and returns at
most 8 validated candidates. For slow uplinks, prefer the local OSV mirror over
repeatedly syncing the full `osv` mirror.

## HTTP: gzip, ETag revalidation + immutable asset caching

`internal/api/middleware.go` compresses responses >= 1 KiB when the client
accepts gzip (pooled writers, no redirect following side effects) and
serves fingerprinted `/assets/*` with
`Cache-Control: public, max-age=31536000, immutable`. Keep the SPA built
with hashed asset names (default Vite output) so the one-year cache stays
correct. Reports/exports that are not conditionally revalidated remain
`private, no-store`.

Hot JSON GET endpoints (`/board/bootstrap`, `/dependency-packages`,
`/findings/packages`, `/intelligence/osv-mirror`, `/system/autonomy`, reports,
trends, overview, fleet) emit a strong `ETag`, `Cache-Control: private,
no-cache`, and `Vary: Accept-Encoding, Cookie, Authorization`, returning
`304 Not Modified` with no body when `If-None-Match` matches (weak or strong).
ETag hashing strips volatile `generated_at` timestamps so polling clients
revalidate until the substantive payload changes. CSV exports stream row by
row (`streamCSV`), and SBOM/SARIF downloads stream canonical records directly
from the database response writer with `Cache-Control: private, no-store`;
none buffer the whole export in memory.

## Frontend adaptive polling

Console pages refresh on visibility-aware intervals (pause when the tab is
hidden, back off on unchanged etags) rather than fixed tight loops; heavy
lists are server-paginated at 25 rows with server-side grouping
(`/findings/packages`, `/findings/advisories`,
`/intelligence/matches`), so client memory stays flat on large portfolios.
If a deployment sits behind a slow proxy, raise intervals in the route
components instead of disabling polling - stale worker lease states are
surfaced via `GET /api/v1/fleet/status` either way.

## Reproducible benchmark harness

Run `just bench-compare` (or `scripts/bench-compare --out <path>`) for a
checked-in baseline at [benchmark-baseline.json](benchmark-baseline.json). It
builds `bin/parcelot`, generates a deterministic 200-package lockfile fixture,
discards one warm-up run and reports p50/p95/mean/min/max for
`parcelot ci scan --offline --no-secrets --no-misconfig`. Set
`PARCELOT_BENCH_BASE_URL` and a read-only `PARCELOT_BENCH_TOKEN` to also
measure `/api/v1/board/bootstrap?trend_days=30` against a running instance.
No performance claim should be published without the matching command and
fixture input.

## Worker throughput checklist

1. Match `PARCELOT_SCAN_WORKER_CONCURRENCY` to host CPU/RAM per slot;
   `max_concurrency` registered at claim time must equal it.
2. Size sandbox `max_disk_mib` and `max_memory_mib` consistently (tmpfs
   workspace shares memory accounting).
3. Re-provision Grype DB inside its 120-hour freshness window
   (`scripts/ensure-grype-db`); stale DBs fail scans honestly.
4. Watch `parcelot_worker_pool_*` Prometheus gauges: queued demand rising
   while capacity is idle means pool/region mismatch, not slow workers.


## Round 2 hot-path optimizations

- `/api/v1/dependency-packages` and `/api/v1/findings/packages` compute
  summary and page rows from one materialized PostgreSQL CTE execution instead
  of rebuilding the full query twice; the fallback scan-package aggregate no
  longer joins `scan_evidence`/`projects` through a nested loop per package
  row.
- `/api/v1/board/bootstrap` keeps its concurrent fan-out while reusing
  single-query reads and returning ETag-revalidatable JSON; the web client
  sends `If-None-Match` and reuses cached body data on 304.
- `/api/v1/scan-requests/:id/sbom`, `/api/v1/scan-requests/:id/sarif`,
  `/api/v1/findings?format=csv`, and `/api/v1/audit-events?format=csv` stream
  from PostgreSQL directly to the response writer.
- Private mirror overrides also reduce external dependency latency in
  restricted networks: set `PARCELOT_NPM_REGISTRY_URL` and sibling registry
  vars, `PARCELOT_EOL_API_URL`, and `PARCELOT_OFFLINE_MODE=true` where no
  public egress exists (see [external-dependencies.md](../architecture/external-dependencies.md)).
- Measured on the local seeded database (378 findings, 109 package groups)
  after prepared plans warm: `/api/v1/dependency-packages?limit=25` p50 14.34 ms
  (p95 18.13 ms; 44.6 ms before), `/api/v1/findings/packages?sort=impact&limit=200`
  p50 18.15 ms, and `/intelligence/matches` frontier query ~8 ms (78 ms before
  with duplicate CTE passes). `/api/v1/board/bootstrap?trend_days=30` p50
  27.48 ms (p95 34.41 ms; 53.55 ms before) - the board fan-out remains above
  the 15 ms target because the 200-row grouped packages query alone takes
  about 15 ms plus serialization. Conditional `If-None-Match` revalidation
  returns bodyless 304s; response body bytes are 166830 / 40303 before gzip.

## Streamed archives, engine caching & frontend tuning

- **Streamed archive/spool handling**: full-repository scan archives and
  materialization tars stream through bounded on-disk spools while hashing
  (`internal/api/scan_materialization.go`, [`internal/api/handlers_scan_start.go`](../../internal/api/handlers_scan_start.go)), and heavy
  intelligence mirrors already spool to disk (`internal/intel.FetchToSpool`) —
  memory no longer scales with archive size.
- **Engine version probe caching**: scan workers cache pinned-engine version
  probes per engine path (`internal/scanworker/engine.go`), so the
  exact-version check is paid once per process instead of per run.
- **Immediate worker re-claim**: a scan slot that completes a run claims the
  next queued job immediately (`internal/scanworker/run.go` `runSlot`) instead
  of sleeping to the poll interval; `LISTEN`/`NOTIFY` wakeup covers idle slots.
- **Frontend query tuning & lazy chunks**: heavy lists stay server-paginated
  and grouped (`/findings/packages`, `/findings/advisories`), and routes load
  as lazy chunks (`React.lazy` + `Suspense` in `apps/web/src/main.tsx`) so the
  initial bundle stays small while fingerprinted assets keep the one-year
  immutable cache.

## Round 3: Board visible-rows-first and 100k-finding scale

Seeded fixtures (both are scratch databases; the shared `parcelot` database is
never used for load tests):

```sh
# Realistic: the 8-project dev/e2e seed, 705 stored findings (378 latest
# default-branch findings, 109 package groups).
# 10x fixture: 200 projects and 100,000 findings.
python3 scripts/perf-seed --database parcelot_v21_big --projects 200 --findings 100000
```

The Board query (`PortfolioBoardPackages` in `internal/store/findings_board.go`)
was rewritten around the visible rows instead of materializing portfolio-wide
detail:

- It aggregates directly from `scan_findings` joined to the latest per-project
  dependency scan, with no portfolio facet summary, environment/reachability
  joins, or per-finding automation lateral lookups.
- It pages with a bounded top-N sort, then resolves exposure (scan package
  groups), KEV/EPSS, advisory IDs, fixed-version candidates, and open
  PR/issue matches only for the 200 visible groups.
- `scoped`, `paged`, and `details` CTEs are materialized so PostgreSQL's
  prepared-statement generic plan cannot inline `details` and rescan it per
  row. That generic-plan regression alone made the small Board query take
  ~40 ms instead of ~7 ms; the same fix keeps the 100k-finding query stable.
- `PortfolioReport`'s ecosystem query now groups package rows once and rolls
  up the groups instead of sorting 100k distinct composite tuples.

Measured with the API running alone against each scratch database, same
machine, same command (`urllib` request per sample for the realistic baseline
comparison; persistent connection and `Server-Timing` also shown):

| Path / fixture | Baseline | After | Change |
| --- | ---: | ---: | ---: |
| `GET /board/bootstrap?trend_days=30`, 8 projects / 378 latest findings | 27.70 ms p50, 49.65 ms p95, 154,719 B | 10.63 ms p50, 14.94 ms p95, 129,494 B | -61.6% p50, -16.2% body; target < 15 ms met (persistent p50 13.18 ms, server `app;dur` p50 12.70 ms) |
| `GET /findings/packages?sort=impact&limit=200`, same fixture | 18.26 ms p50 | 15.16 ms p50 (14.48 ms keep-alive, server 14.09 ms) | -17.0% p50 |
| `GET /reports/portfolio`, same fixture | n/a | 2.55 ms p50 | - |
| `GET /board/bootstrap?trend_days=30`, 200 projects / 100k findings | 3,378.7 ms single request (3,377.98 ms server) | 460.11 ms p50, 514.04 ms p95, 277,268 B (server 459.67 ms) | -86.4% p50 vs baseline; 3.6x faster than the 1,662.6 ms first slim |
| `GET /reports/portfolio`, 200 projects / 100k findings | 731.4 ms single request | 367.27 ms p50, 383.17 ms p95 (server 366.80 ms) | -49.8% p50 |
| `GET /findings/packages?sort=impact&limit=200`, 200 projects / 100k findings | not interactive | 3,386.9 ms | Residual: full portfolio package facet/summary still scans all findings; candidate for the same visible-rows-first rewrite |
| `GET /findings/advisories?sort=risk&limit=25`, 100k findings | n/a | 2,283.0 ms | Residual: cross-repo advisory grouping scans all findings |
| `GET /findings?limit=25`, 100k findings | n/a | 857.9 ms | Residual: full finding facet query |
| `GET /overview`, `/board/fix-this-week?limit=10`, `/intelligence/matches?limit=25`, 100k findings | n/a | 6.4 ms / 32.3 ms / 14.8 ms | Within interactive budget |

The < 15 ms target is met on the realistic fixture (10.63 ms fresh-request
p50; 12.70 ms server-only p50). At 200 projects / 100k findings the Board is
460 ms rather than 15 ms; the remaining cost is grouping 100k findings into
84,109 groups and sorting for the top 200, so the residual is reported rather
than hidden behind a stale cache.

### Medium-repository scan time

Fixture: `expressjs/express` 4.17.0 (`226` files, `1.6 MiB`, cached under
`~/.cache/parcelot-work/medium/express-4.17.0`), measured with
`bin/parcelot ci scan <dir> --offline --quiet --json <out>` and
`--incremental <prior.json>` for the unchanged repository:

| Mode | Samples | p50 |
| --- | --- | ---: |
| Cold (no prior report) | 4220.2 ms first invocation (cold binary/filesystem cache), 64.3 ms, 59.8 ms | 64.3 ms warm-cold |
| Incremental (unchanged repo) | 49.4 ms, 54.5 ms, 59.8 ms | 54.5 ms |

Incremental scan is ~15% faster on this medium JS repository, not the 50%
target. The blocker is measured: the fixed cost is the bounded secret,
misconfiguration, and reachability walk of all 226 files (~50 ms); dependency
parsing/OSV work is only ~10 ms of the total for this repository. Caching
unchanged-file digests for the non-dependency observation passes is the next
step; until then the measured result and blocker are recorded here.

### Install-gate (`parcelot shield`) decision latency

Budget: decision p95 <= 50 ms with a warm local cache (competitive plan
§16). Reproducible checks:

```sh
GOTMPDIR=$PWD/.cache/go-tmp go test -v ./cmd/parcelot -run TestShieldWarmDecisionLatencyBudget -count=1
GOTMPDIR=$PWD/.cache/go-tmp go test -v ./internal/shield -run TestWarmCacheDecisionLatencyBudget -count=1
```

Measured on `tdub` (2026-12-31): file-warm signed cache gate setup + decision
p50 96.04 us / p95 125.616 us over 200 iterations; in-process warm cache p50
280 ns / p95 341 ns over 500 iterations. Both are far under the 50 ms budget
for decision evaluation itself; process startup of the CLI/package manager is
separate and not counted as decision latency.

### 200-project / 100,000-finding portfolio query optimization (migration `0090`)

Measured on `2027-01-02` against a disposable `parcelot_perf` database seeded
via `python3 scripts/perf-seed --database parcelot_perf --projects 200 --findings 100000`
(`scan_findings` 86 MB, `scan_packages` 45 MB, 10 sequential warm HTTP requests
per endpoint through local `./bin/parcelot-api` on `127.0.0.1:18098`):

| Endpoint | Before p50 | After p50 | Delta p50 | Before p95 | After p95 | Delta p95 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `GET /api/v1/board/bootstrap` | 522.44 ms | 518.97 ms | -0.7% | 593.25 ms | 594.42 ms | +0.2% |
| `GET /api/v1/findings/packages?limit=50` | 3329.78 ms | 3151.65 ms | -5.3% | 14989.32 ms | 6250.45 ms | -58.3% |
| `GET /api/v1/findings/advisories?limit=50` | 3084.97 ms | 2593.92 ms | -15.9% | 5318.79 ms | 9253.93 ms | +74.0% |
| `GET /api/v1/security-graph?limit=50` | 52.45 ms | 52.28 ms | -0.3% | 53.44 ms | 57.71 ms | +8.0% |

Changes shipped in migration `0090` (`migrations/0090_portfolio_perf_indexes.sql`)
and `internal/store/findings.go`:

- Five targeted covering/partial indexes: partial open-item covering index on
  `github_automation_items`, default-branch covering index on `scan_evidence`
  (confirmed `Index Only Scan`, `Heap Fetches: 0`, 5 buffer hits), composite
  indexes on `scan_findings` (package and vulnerability lookup paths) and
  `finding_assessments`.
- Materialized `open_auto` CTE replacing 200,000 full-table `LATERAL` probes
  against `github_automation_items`.
- Hash-grouped `eco_pkg_keys` replacing duplicate `COUNT(DISTINCT ROW(...))`
  disk-spilling sorts (15.9 MB external merge spill in baseline `EXPLAIN`).
- Deferred `array_agg`/`jsonb_agg` detail aggregation (`paged_details` /
  `adv_details`) so only the 50 paged rows pay detail aggregation cost.

Residual bottleneck measured via `EXPLAIN (ANALYZE, BUFFERS)`:
`scan_packages` lookup in `scoped_mat` still runs 100,000 `Memoize` B-tree
misses (62,993 evictions, 300,079 shared buffer hits, ~335 ms) and `scoped_mat`
spills temp pages (`temp written=2495`) because all 100k rows carry wide text
and JSON columns before grouping. Pushing a single-pass summary / hash-join
rewrite or pre-aggregated latest-run summary table is the next step to bring
`/findings/packages` and `/findings/advisories` under 500 ms.

### Migration `0091`: covering `scan_packages` index, narrow CTEs, single-pass advisories, and `work_mem='32MB'`

Changes shipped in `migrations/0091_perf_and_ecosystem_vocab.sql`,
`internal/store/findings.go`, `internal/store/findings_board.go`, and
`internal/store/reports.go`:

- Added covering index `scan_packages_org_run_purl_path_inc_groups_idx`
  (`org_id, scan_run_id, purl, source_path` `INCLUDE (dependency_groups)`).
  Confirmed `Index Only Scan`, `Heap Fetches: 0`, `14.80-21.56 ms` for all
  84,000 package rows (eliminating the 300,079 buffer hits from `Memoize`).
- Scoped `latest_pkgs`, omitted wide text/JSONB/CWE columns from `scoped_mat`
  on grouped views, deferred open PR/issue lookups to the <=200 paged rows,
  merged `PortfolioAdvisories` into a single-pass `UNION ALL` CTE (removing
  the duplicate 100k-row `portfolioPackagesSummary` scan), and replaced
  `regexp_replace` basename extraction in `PortfolioReport` with `split_part`.
- Added `withReadWorkMem` (`SET LOCAL work_mem = '32MB'` in a read-only
  transaction) on `PortfolioPackages`, `PortfolioAdvisories`, and
  `PortfolioBoardPackages`.

Measured on `2027-01-02` on disposable `parcelot_perf` (`200 projects`,
`100,000 findings`, 2 warm-ups + 10 sequential requests per endpoint):

| Endpoint | Migration `0090` p50 | `0091` pass 1 p50 (default `work_mem`) | `0091` pass 2 p50 (`work_mem=32MB`, loaded host) | Bare `latest_pkgs` `EXPLAIN` |
| --- | ---: | ---: | ---: | ---: |
| `GET /api/v1/board/bootstrap` | 518.97 ms | 639.71 ms | 888.95 ms (p95 1070.52 ms) | n/a |
| `GET /api/v1/findings/packages?limit=50` | 3151.65 ms | 2369.70 ms (-24.8%) | 3105.37 ms (p95 9214.39 ms) | 1393.10 ms / 532.98 ms |
| `GET /api/v1/findings/advisories?limit=50` | 2593.92 ms | 1704.29 ms (-34.3%) | 1922.96 ms (p95 12111.32 ms) | n/a |
| `GET /api/v1/security-graph?limit=50` | 52.28 ms | 64.68 ms | 106.65 ms (p95 128.78 ms) | n/a |

Residual: full uncached 100k-row grouping across 84k unique package groups
remains in the ~1.7-3.1 s range depending on host load and cold disk reads
(bare `scan_findings` index-only scan alone took 240-1192 ms across runs).
No denormalized summary table was added in order to avoid staleness and
write-amplification complexity.
