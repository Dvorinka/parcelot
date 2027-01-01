# Parcelot trust center and security overview

Status: living document, updated with releases. This is a technical transparency
overview, not a certification or legal opinion. Parcelot has no SOC 2, ISO
27001, or FedRAMP audit report today; do not claim one. Mapping to control
frameworks is a starting point for a customer's own assessment.

## What Parcelot is

Parcelot is a self-hosted dependency-security control plane (Go API,
PostgreSQL 16, React console, isolated workers). The MIT core runs in the
customer's environment. There is no mandatory SaaS account, no mandatory
telemetry, and no vendor access to tenant data.

## Architecture and trust boundaries

- `parcelot-api` holds PostgreSQL credentials and `PARCELOT_SECRET_KEY`; it
  executes orchestration, static dependency parsing, policy, and immutable
  evidence storage. It executes no scanner, updater, or agent code.
- `parcelot` CLI is client-side; `parcelot ci scan` can scan standalone or
  upload redacted evidence.
- `parcelot-scan-worker`, `parcelot-update-worker`, and `parcelot-agent-worker`
  are external leased workers over HTTPS with per-pool scoped tokens, no
  PostgreSQL credentials, heartbeats, cancellation, and terminal envelopes.
- `parcelot-sandbox` runs scanner processes under the default Linux rootless
  bubblewrap backend (namespaces, seccomp, zero capabilities, cgroup limits,
  bounded noexec tmpfs) where supported; unsupported hosts must not claim
  sandbox parity.
- Ed25519-signed air-gap bundles carry intel/mirror data; offline mode
  (`PARCELOT_OFFLINE_MODE`) blocks public egress while allowing loopback and
  private control-plane paths.

See [architecture overview](../architecture/overview.md) and
[scan isolation design](../development/scan-isolation-design.md).

## Data flows and retention

- **Inbound:** repository metadata and blobs from configured forges/registries,
  webhook payloads (HMAC-verified, replay-protected), dependency/advisory/OSV/
  KEV/EPSS/NVD/GHSA/RustSec/GoVulnDB/OpenSSF/PyPA mirrors, optional news feeds
  and optional BYO-key connectors configured by the operator.
- **Stored:** org/user/team/project records, encrypted provider/SSO/registry/
  notification secrets (AES-256-GCM under `PARCELOT_SECRET_KEY`), content-
  addressed inventory evidence, immutable scan artifacts (local directory or
  S3-compatible object store), normalized findings/advisories, audit events.
- **Outbound:** only operator-configured destinations: forges/registries,
  notification webhooks/email/Slack/Teams-style endpoints, SIEM streaming
  (webhook/syslog TLS/OTLP logs), optional Sentry/OTel endpoints when enabled,
  and explicitly configured external mirrors. No hidden analytics/telemetry.
- **External findings ingest:** SARIF 2.1.0, generic finding JSON, CSAF 2.0 and OpenVEX 0.2.0 imports are strictly validated and bounded (16 MiB), preserve raw+normalized artifacts, pin engine provenance and dedupe keys, and never execute external engines in the control plane.
- **Modules:** signed `parcelot.module.v1` archives are verified with Ed25519 keys in `PARCELOT_MODULE_TRUSTED_KEYS`, pinned by manifest and archive SHA-256, and executed only in `parcelot-scan-worker` under capability-derived sandbox network/write limits. Reference module: `modules/example`.
- **Signed snapshots, mitigation rules, BYO connectors:** air-gap exports carry
  signed per-source snapshot manifests (`0078`); generated virtual patch rules
  are draft log-only by default, dual-control approved, bounded by expiry and
  never auto-applied (`0079`); BYO-key connector data is tenant-local with
  license/provenance metadata and is deleted immediately on disconnect (`0080`);
  runtime setting secrets are sealed with `PARCELOT_SECRET_KEY` (`0081`).
- **Retention:** operator-owned storage; cleanup endpoints exist for terminal
  queue/webhook/automation records. Back up PostgreSQL and artifact storage
  together; restore and retention policies are the operator's responsibility
  until automated retention/legal-hold controls ship.

## Security controls currently shipped

- Opaque hashed sessions and API tokens; Argon2id passwords; scoped tokens
  (read-only by default, writes opt-in); token redaction in outputs/logs.
- OIDC PKCE SSO, SAML 2.0 SP (signature/wrapping/audience/replay/expiry tests),
  SCIM 2.0 provisioning and deprovisioning that revokes sessions/tokens.
- Org isolation, project ACLs (`read`/`triage`/`maintain`), centralized policy
  engine, dual-control risk acceptances, audit CSV/API, HA leader-fenced jobs
  and SIEM streaming.
- Webhook HMAC verification, replay protection, CSRF/origin checks on
  state-changing cookie requests, security headers, CSP, gzip/ETag handling.
- Source/artifact integrity: size/SHA-256-verified immutable artifacts,
  incomplete-scan gating (corrupt/unreadable lockfiles never pass as clean),
  evidence quality grades and provenance on findings, plus typed
  finding kind/reachability tier/source provenance metadata (migration 0070).
- Agent safety: 27 task-shaped MCP tools (20 read-only), preview-first writes
  with `confirm=true`, human approval endpoints excluded from MCP, agent worker
  propose-first with zero credentials, tests proving cross-tenant isolation
  and approval cannot be bypassed over API/CLI/MCP.
- Machine discovery: `/llms.txt` and `/.well-known/agents.json` describe public
  transport/safety metadata with no tenant data or secrets.

## Supply-chain and release provenance

- Releases publish Linux/macOS amd64/arm64 archives with `SHA256SUMS`,
  keyless Sigstore signing (`SHA256SUMS.sigstore.json`), and an `install.sh`
  verified by checksum.
- Container images build with SBOM and `provenance: mode=max` attestations
  through the container build workflow; images are multi-arch GHCR packages.
- Dependencies are pinned in `go.mod`/`go.sum` and the web lockfile; CI runs
  static analysis, Go tests/vet, DB-backed race tests, Playwright E2E with axe,
  parser corpus, and runtime sandbox probes.
- [Optional AI drafts](ai-providers.md) are off by default. Admins can test a
  provider or request a project draft. Migrations 0068 and 0069 store sealed
  credentials, scoped limits, usage and separate cited drafts. Estimates can
  differ from vendor bills. See the [API tests](../../internal/api/ai_db_test.go)
  and [concurrent admission test](../../internal/store/ai_budget_db_test.go).
- Known gaps tracked by the roadmap (do not claim these as present):
  cryptographic-agility/hybrid post-quantum signing (Phase 31), full media/
  artifact malware scanning, live email/DNS/network monitoring, policy-as-code
  admission gate, case management, WebAuthn/step-up (Phase 25-31), and
  automated retention/legal hold/auditor portal.

## Vulnerability disclosure

See [SECURITY.md](../../SECURITY.md) for supported versions, private reporting
via GitHub security advisories, response expectations, and scope. Do not open
public issues for exploitable vulnerabilities.

## Control mapping (informational, non-certified)

| Area | Parcelot evidence to collect for a customer assessment |
| --- | --- |
| Access control | SSO/SAML config, SCIM state, org/team/project ACL tests, token scope/audit exports |
| Change management | Git history, PR CI results, signed release checksums/Sigstore bundle, image SBOM/provenance attestations |
| Vulnerability management | Scan artifacts, normalized findings with evidence grades, VEX/risk-acceptance records, remediation/verification scans, audit events |
| Cryptography | TLS termination configuration, `PARCELOT_SECRET_KEY` handling, signed air-gap bundle verification; see PQC programme in the competitive plan |
| Logging and monitoring | Audit events API/CSV, SIEM streaming config, Prometheus `/metrics`, optional OTLP/Sentry |
| Backup and recovery | Operator backup of PostgreSQL + artifact store; documented production runbook; restore drill tracked in roadmap |
| Data protection | Self-hosted data residency, encrypted secrets, no mandatory telemetry, redaction tests |
| Incident response | SECURITY.md reporting path, admission/agent approval boundaries, cancellation/lease fencing, audit trail |

## Customer due-diligence checklist (quick)

1. Confirm deployment topology (Compose, systemd, Helm, air-gap) and egress.
2. Verify `PARCELOT_SECRET_KEY` length/rotation plan and TLS termination.
3. Review SSO/SCIM groups and admin/token scopes; rotate default bootstrap
   credentials.
4. Confirm artifact storage backend, backup, restore, and retention.
5. Review enabled feeds, connectors, notifications, and observability sinks.
6. Run `./scripts/verify` (or CI equivalent) on the pinned release commit and
   verify release signatures with Cosign.
