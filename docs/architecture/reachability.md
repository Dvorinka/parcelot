# Reachability evidence

Parcelot reports two different facts. The reachability class describes what
the evidence supports. The tier describes how the scanner knows. A loaded
module alone cannot establish that an affected function ran.

| Input | Class | Tier |
| --- | --- | --- |
| Repository imports and Go selector calls | Imported, reachable, unreachable, or unknown | Dependency |
| govulncheck affected package frame without a function | Imported | Dependency |
| govulncheck affected function frame | Reachable | Symbol |
| Observed module load | Imported, unless a reachable result already exists | Runtime |
| Observed affected function call | Reachable | Runtime |

## Supply observations from CI

Both flags are optional. Paths are absolute or relative to the scanned
directory. Keep evidence outside the checkout so the normal repository scan
does not inspect the files. Each input must be a regular file of at most
16 MiB. The CLI reads the files locally. The API never runs govulncheck.

```sh
parcelot ci scan . --govulncheck /work/calls.json \
  --runtime-evidence /work/observations.json --json report.json
```

Add `--upload` to send normalized findings to a connected instance.
Use a captured `govulncheck -json` stream for the same build. The affected
frame must match the Go module, version and advisory ID or alias. A function
in a caller frame cannot establish a vulnerable call. The strongest matching
trace wins regardless of stream order. Missing traces and OSV records alone
leave the repository analysis in effect.

The runtime input is a single `parcelot.runtime.v1` document. Replace these
illustrative timestamps with the actual collection and expiry times.

```json
{
  "schema": "parcelot.runtime.v1",
  "observed_at": "2027-01-01T10:00:00Z",
  "expires_at": "2027-01-02T10:00:00Z",
  "observations": [
    {"kind": "module", "purl": "pkg:npm/widget@1.2.3"},
    {
      "kind": "function",
      "purl": "pkg:golang/example.org/lib@v1.0.0",
      "vulnerability_id": "CVE-2026-4321"
    }
  ]
}
```

- The CI operator maps an observed function to the affected advisory locally.
  Supply a versioned package URL exactly as recorded by Parcelot. A function
  also needs an exact vulnerability ID or alias. The same package version can
  occur in multiple manifests. Observations apply to all matching occurrences
  in this scan.
- Times use RFC 3339 with second precision. The observation must already have
  occurred and expire within 30 days of collection. The CLI rejects expired
  input, unknown fields, invalid event shapes and more than 50,000 events.
- Parcelot retains the matched event kind, Unix timestamps and prior static
  class, source and tier under `source_provenance.runtime_observation`.
  Unmatched observations, function names, stack frames and arguments are
  excluded from that upload. The evidence is client-attested.
- The normalized artifact is historical. At expiry the next API read uses
  the static result for scan rows, diffs, portfolio filters, counts and
  package groups. Quick rescans preserve the original deadline. Incremental
  CLI scans recompute evidence. There is no expiry job.
- An absent observation never suppresses a finding. VEX assessments, severity
  thresholds and the gate remain independent. Omit the flags for a new
  repository-only scan.

## Reproduce the comparison

Run `go test ./internal/ciscan -run TestPinnedReachabilityCorpus -v`.
The four-advisory fixture has one observed affected call. One more function
is statically callable behind a disabled branch. Two advisories share the
dependency but have no matching function trace.

| Tier considered individually | True call matches | False call matches |
| --- | ---: | ---: |
| Dependency | 1 | 3 |
| Symbol | 1 | 1 |
| Runtime | 1 | 0 |

These are fixture counts for positive call evidence at each tier. The
combined view keeps the possible symbol call even when the observation
window misses it. This comparison does not estimate production accuracy.
The API regression test `TestCIRuntimeEvidenceExpiryDB` checks the same
finding before and after expiry, including the gate and portfolio filters.
