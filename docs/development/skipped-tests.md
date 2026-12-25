# Skipped test audit

Audited 2026-12-25 on this Linux host with:

```sh
TMPDIR=$PWD/.cache/tmp GOTMPDIR=$PWD/.cache/go-tmp go test -v ./...
```

The default run reports 12 top-level `--- SKIP` tests (15 including three
`TestSandboxRejectsMissingResourceLimits` subtests). There are no other hidden
skips in the default package set.

| Test | Package | Why skipped by default | How to run / justification |
| --- | --- | --- | --- |
| `TestInstallMaxUserNamespacesShimWritableNoop` | `cmd/parcelot-sandbox` | Host denies writes to `/proc/sys/user/max_user_namespaces` (`permission denied`). | Requires root or a host with writable user-namespace sysctl; cannot be enabled unprivileged here. The related seccomp/copy/isolation unit tests pass. |
| `TestSandboxIsolationBoundaries` | `internal/scanworker` | Requires `PARCELOT_TEST_SANDBOX=1` and built `bin/parcelot-sandbox`. | Run with `just backend-build` then `PARCELOT_TEST_SANDBOX=1 go test -v -run TestSandbox ./internal/scanworker`; passes in the runtime probe gate. |
| `TestSandboxMemoryLimitKillsScannerNotWorker` | `internal/scanworker` | Same sandbox probe gate. | Same command; cgroup memory limit probe passes. |
| `TestSandboxPIDLimitBoundsForkBomb` | `internal/scanworker` | Same sandbox probe gate. | Same command; bounded PID probe passes. |
| `TestSandboxCancellationAndTimeoutReapEverything` | `internal/scanworker` | Same sandbox probe gate. | Same command; timeout/cancellation cleanup passes. |
| `TestSandboxRejectsMissingResourceLimits` (`missing_disk`, `missing_mem_pids`, `missing_cpu`) | `internal/scanworker` | Same sandbox probe gate (three subtests). | Same command; fail-closed validation passes. |
| `TestSandboxDiskQuotaBoundsWorkspace` | `internal/scanworker` | Same sandbox probe gate. | Same command; tmpfs quota probe passes. |
| `TestSandboxCPUQuotaThrottlesScanner` | `internal/scanworker` | Same sandbox probe gate. | Same command; CPU throttle probe passes. |
| `TestSandboxReportsOOMKill` | `internal/scanworker` | Same sandbox probe gate. | Same command; OOM-kill classification passes. |
| `TestSandboxPreflight` | `internal/scanworker` | Same sandbox probe gate. | Same command; preflight probe passes. |
| `TestSandboxOfflineNetworkHasNoProxyOrUplink` | `internal/scanworker` | Same sandbox probe gate. | Same command; offline network block passes. |
| `TestSandboxedProcessExecutesNonRoot` | `internal/scanworker` | Same sandbox probe gate. | Same command; non-root execution passes. |
| `TestSandboxedProcessRunsOSVThroughAllowlistedProxy` | `internal/scanworker` | Needs `PARCELOT_TEST_SANDBOX_NETWORK=1`, pinned `.cache/tools/osv-scanner`, and built `bin/parcelot-sandbox`. | Run with `PARCELOT_TEST_SANDBOX=1 PARCELOT_TEST_SANDBOX_NETWORK=1 go test -v -run TestSandbox ./internal/scanworker`; passes with the allowlisted proxy probe. |

## Separately gated suites

These suites are compile-tagged or environment-gated and are not part of the
default `go test ./...` run; they are run in the full local gate and CI:

- `DATABASE_URL_TEST=... go test -race -tags=dbtest -p 1 ./internal/store ./internal/api -count=1`
  runs 100% of PostgreSQL-backed store and API tests. Without
  `DATABASE_URL_TEST`, the dbtest helpers skip, so always pass a scratch test
  database. The 2026-12-25 run on `parcelot_v21_test` passed.
- `PARCELOT_TEST_SANDBOX=1 PARCELOT_TEST_SANDBOX_NETWORK=1 go test -v -count=1 -run TestSandbox ./internal/scanworker`
  runs the 12 sandbox integration tests above. The 2026-12-25 run passed
  12 top-level tests and 5 subtests with no skips (see final verification
  report).
- `git` and `xmllint` tests in `internal/updateworker` and `internal/auth` are
  not skipped on this host; both binaries are installed and those tests pass.
  Hosts without them get an explicit `git unavailable` or `xmllint unavailable`
  skip from the tests themselves.
