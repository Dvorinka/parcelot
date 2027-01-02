# GitHub & CI/CD Hardening

Parcelot provides deterministic GitHub Actions workflow hardening checks and a read-only GitHub repository posture auditor (migration `0088`).

## Workflow Rules (`PARCELOT-CICD-001`..`008`)

- `PARCELOT-CICD-001` (HIGH): third-party GitHub Action not pinned to a full 40-char commit SHA.
- `PARCELOT-CICD-002` (CRITICAL): `pull_request_target` combined with untrusted PR head ref/SHA checkout.
- `PARCELOT-CICD-003` (HIGH): untrusted `github.event.*` expression interpolation inside workflow YAML.
- `PARCELOT-CICD-004` (MEDIUM/HIGH): missing top-level `permissions` block or `permissions: write-all`.
- `PARCELOT-CICD-005` (MEDIUM): `secrets: inherit` passed to reusable workflows.
- `PARCELOT-CICD-006` (HIGH): self-hosted runner exposed to PR triggers.
- `PARCELOT-CICD-007` (HIGH): unverified `curl | sh` or `wget | sh`.
- `PARCELOT-CICD-008` (MEDIUM): CI job container image not pinned to `@sha256:<digest>`.

## Read-Only GitHub Posture Auditor

`POST /api/v1/repo-posture/audit` performs read-only REST checks (branch protection, required reviews/status checks, signed commits, secret scanning, Dependabot updates, default workflow token permissions) using `egress.WrapTransport` so `PARCELOT_OFFLINE_MODE` is strictly enforced, producing a 0..100 score and remediation checklist.

## API & Console Surface

- `POST /api/v1/repo-posture/cicd/scan`
- `GET /api/v1/repo-posture/cicd/findings`
- `POST /api/v1/repo-posture/audit`
- `GET /api/v1/repo-posture/audits`

View findings and audits under `/security?tab=posture`.
