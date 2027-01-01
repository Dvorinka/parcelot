# Provider connections: setup & webhooks

Parcelot connects to forges through `internal/provider` (`RepoClient` read
surface for sync/inventory/archive scans; `WriteClient`-style writers for
fix PRs, issues, comments, and commit statuses where supported) and to OCI
registries through the dedicated OCI v2 client. All provider secrets are
AES-256-GCM sealed at rest (`PARCELOT_SECRET_KEY`). Webhook receivers verify
signatures before processing and record durable deliveries
(`parcelot_list_webhook_deliveries`); replay is admin-only and atomic
([`internal/api/handlers_webhook_admin.go`](../../internal/api/handlers_webhook_admin.go)).

General flow for every forge: **Integrations -> New connection** (or
`POST /api/v1/connections/provider`), paste credentials, Parcelot verifies
identity, sync enqueues repository discovery + inventory, and you select
repositories. Set `PARCELOT_PUBLIC_URL` to the public HTTPS base URL first -
every webhook/redirect URL below derives from it.

## GitHub App (recommended for GitHub)

1. Settings -> Integrations -> GitHub App -> **Create via manifest flow**
   (per-instance app; Parcelot never centralizes a shared private key). You
   can also register a pre-created app with `parcelot github-app connect
   --app-id <id> --pem-file <key.pem>` or `POST /api/v1/github-app/register`.
   Private keys, webhook secrets, and optional OAuth client secrets are
   stored AES-256-GCM sealed.
2. The manifest requests write access to Checks, Contents, Issues, Pull
   requests, and Commit statuses, plus read-only access to Actions,
   Administration, Attestations, Deployments, Environments, Metadata,
   Packages, Repository security advisories, Secret scanning alerts, Code
   scanning alerts, Dependabot alerts, and organization Members and
   Administration. It subscribes to `push`, `repository`, `pull_request`,
   `pull_request_review`, `pull_request_review_comment`, `issues`,
   `issue_comment`, `check_run`, `workflow_run`, `release`,
   `deployment_status`, `repository_advisory`, `dependabot_alert`,
   `code_scanning_alert`, `secret_scanning_alert`, and `registry_package`.
   Checks lets Parcelot publish `parcelot/policy-gate` results on pull
   requests; Commit statuses covers commit-status publishing, and the
   read-only scopes prepare CI, deployment, package, and security-posture
   integrations without granting workflow, secret, or repository-admin write
   access. Reduce scopes in GitHub App settings if only repository sync is
   needed. Existing installations must also set **Checks: Read and write**
   (and accept any other requested permissions), approve the GitHub
   installation update, then run **Recheck access** in Integrations (or
   `POST /api/v1/github-app/reconcile`); otherwise gating returns
   `github_checks_permission`.
3. Webhook URL: `https://<your-parcelot>/api/v1/webhooks/github`. Deliveries
   must carry `X-Hub-Signature-256` (`sha256=` HMAC-SHA256); payloads over
   2 MiB are rejected, duplicates are deduplicated per app and delivery ID,
   and delivery state is recorded as `received`, `queued`, `processed`,
   `ignored`, or `failed`.
4. Install on the account/org. The install callback verifies signed state
   (and OAuth ownership when configured) before binding the installation.
   Parcelot reconciles installations
   (`POST /api/v1/github-app/reconcile`, MCP `parcelot_reconcile_github_app`)
   and syncs repositories. Multiple installations per instance are
   supported; a single shared public app is also supported for
   multi-tenant hosting if you operate the key custody yourself.
5. Writes: fix PRs/issues/statuses via installation tokens (cached per
   credential generation until one minute before expiry; narrowly scoped
   per-repository tokens for brokered worker grants). Public repos default
   to confidential disclosure - see
   [github-automation.md](github-automation.md).
6. Delivery log and replay: `GET /api/v1/webhook-deliveries` lists
   payload-free summaries. Admins can fetch one delivery and replay it with
   `POST /api/v1/webhook-deliveries/:id/replay`, optionally supplying an
   `idempotency_key` and `note`.

## GitHub PAT

1. Create a fine-grained PAT (Contents: read; Pull requests/Issues: write
   only for automation) scoped to the org/repos.
2. Integrations -> GitHub PAT connection: base URL
   (`https://api.github.com` default or your GHES host), token, optional
   namespace filter.
3. Webhook URL: `https://<your-parcelot>/api/v1/webhooks/github-pat`.

## GitLab

1. Create a project-group access token or OAuth app:
   `PARCELOT_GITLAB_URL` (default `https://gitlab.com`),
   `PARCELOT_GITLAB_CLIENT_ID`/`PARCELOT_GITLAB_CLIENT_SECRET` for OAuth mode.
2. Webhook: project/group webhook URL
   `https://<your-parcelot>/api/v1/webhooks/gitlab`, secret token configured
   in Parcelot (verified constant-time as `X-Gitlab-Token`); enable Push,
   Merge request, and Comment events.
3. Nested subgroups are handled (full group path preserved).
4. Writes: merge requests, issues, comments, external commit statuses.

## Gitea

1. Base URL via connection form or `PARCELOT_GITEA_URL`; PAT or OAuth
   (`PARCELOT_GITEA_CLIENT_ID`/`SECRET`).
2. Webhook: `https://<your-parcelot>/api/v1/webhooks/gitea` (HMAC-SHA256),
   events: push, pull_request, issues, issue_comment.
3. Writes: PRs, issues, comments, commit statuses.

## Forgejo

Same client and flow as Gitea (`PARCELOT_FORGEJO_URL`, `*_CLIENT_ID/SECRET`),
webhook `https://<your-parcelot>/api/v1/webhooks/forgejo`. Instance settings
may need webhook delivery allowed for private networks - Parcelot rejects
metadata/private targets per SSRF policy only for outbound notification
destinations; inbound forge webhooks are signature-verified.

## Bitbucket Cloud / Data Center

1. Cloud: app password or OAuth consumer with repository read/write, pull
   request write, and issue write scopes (issue scope only if Parcelot should
   open tracking issues). Data Center: HTTP access token with repository write
   and pull request write permissions.
2. Webhook: `https://<your-parcelot>/api/v1/webhooks/bitbucket`
   (repo:push and related events).
3. Writes: fix PRs, comments, commit statuses and branch cleanup. Cloud also
   opens and updates issue-tracker issues; Data Center has no built-in issue
   tracker, so issue writes return typed `409 provider_write_unsupported`.

## Azure DevOps

1. PAT with Code (read, write) and Pull Request Contribute scopes (plus Build
   read if you annotate builds).
2. Webhook: `https://<your-parcelot>/api/v1/webhooks/azuredevops`
   (code pushed events).
3. Writes: fix PRs (branch refs, file pushes, comments, PR updates/abandon)
   and commit statuses. Azure DevOps Git repositories have no built-in issue
   tracker (work items are a separate service), so issue writes return typed
   `409 provider_write_unsupported`.

## Generic Git

HTTPS git remotes without a forge API: connection base URL plus optional
username/token for HTTPS basic auth (`NewClientForConnectionWithUsername`).
Inventory works over the git protocol surface; no forge webhooks
(no receiver) - rely on scheduled/manual sync, and no writes.

## OCI v2 registries

For container-image digest resolution and scan queueing
([`internal/api/handlers_registries.go`](../../internal/api/handlers_registries.go), `internal/provider/oci.go`):

1. Settings -> Registry connections -> New: registry URL (e.g.
   `https://ghcr.io`), username, secret/password/token (sealed at rest),
   `insecure_skip_verify` only for private test registries.
2. Parcelot verifies connectivity with `GET /v2/` and follows the Bearer
   challenge flow (`WWW-Authenticate: Bearer ...`) with your credentials.
3. Resolve `repository:tag` -> immutable `sha256:` digest
   (`POST /api/v1/connections/registries/:id/resolve`). Every resolved
   tag -> `sha256:` digest is recorded in `registry_image_digests`
   (migration `0050`, unique per connection/repository/tag/digest) and listed
   at `GET /api/v1/connections/registries/:id/images`.
4. Queue a digest-pinned container-image scan
   (`POST /api/v1/connections/registries/:id/scan`, write scope): scan workers
   run Trivy/Grype/Syft against `TargetContainerImage` — offline
   `oci-archive:<tar>` or a `controlled-egress` remote pull of
   `<image>@sha256:<digest>` with the image host in `AllowedEgress`. Floating
   tags are never scanned as-is.
5. Where it runs: Docker Compose and Kubernetes configuration files are parsed
   during repository inventory into deployments with their environment
   (`production`, `staging`, `development`, `unknown`) and image reference.
   Resolved image digests link to matching deployments by digest or
   repository:tag; `GET /api/v1/deployments` lists production first and
   registry image rows carry their environments, workloads and a production
   flag (production-linked digests sort first).

Update/write parity: forges with write clients (GitHub App/PAT, GitLab,
Gitea/Forgejo, Bitbucket Cloud/Data Center, Azure DevOps) support fix PRs,
comments, and commit statuses; issues are supported on GitHub, GitLab,
Gitea/Forgejo and Bitbucket Cloud. Native Check Runs are GitHub-only;
GitLab, Gitea/Forgejo, Bitbucket and Azure DevOps receive commit statuses
instead. Generic git remains read-only (`409 provider_write_unsupported` on
write attempts).

## Troubleshooting

- **401s on sync**: token expired/revoked upstream, or wrong base URL
  (self-hosted forges need their public base, not an internal hostname
  the worker cannot resolve - workers never resolve forge hosts; the
  control plane fetches and brokers short-lived credentials).
- **Webhooks not arriving**: check `parcelot_list_webhook_deliveries` /
  `/integrations` delivery log; verify signature secret matches, and
  that `PARCELOT_PUBLIC_URL` is publicly reachable.
- **Write `409 provider_write_unsupported`**: expected for generic git and for
  issue creation on Bitbucket Data Center and Azure DevOps, which have no
  in-repo issue tracker. PR, comment and commit-status writes work on both.
