# Public policy gate views

Parcelot policy gate checks and commit statuses normally link to a specific
gate evaluation that requires sign-in. Operators can optionally share gate
results publicly without allowing anonymous users to browse the rest of
the console.

## Scopes

A public view is scoped to exactly one target:

- `project` — one active project (`project_id`).
- `repository` — every active project with a matching `repo_full_name`
  (case-insensitive).
- `github_account` — every active GitHub project linked to a GitHub
  connection whose `account_login` matches (case-insensitive).

Views are disabled by default. Nothing is readable anonymously until an
administrator explicitly sets `enabled=true`. Views may also carry an optional
`expires_at` timestamp; an expired view returns `404` exactly like a disabled
or deleted view, without changing its stored settings.

## Customization

Each view stores `title`, `subtitle`, and a `sections` list:

- `verdict` — core verdict, counts, and policy revision (always shown).
- `pull_request` — pull/merge request number, title, author, branches, state,
  and forge URL.
- `evidence` — violation detail. Confidential disclosure always redacts
  evidence even when this section is selected; hidden sections return
  `evidence_reason=section_hidden`.
- `repository` — provider, default branch, and repository link.
- `history` — recent gate evaluations; when omitted only the latest gate is
  returned.

## API and CLI

Administrator endpoints (admin role, write scope for mutations):

- `GET /api/v1/public-views`
- `POST /api/v1/public-views` (create or update by scope target)
- `PUT /api/v1/public-views/{id}` (enable/disable, customize, expire)
- `DELETE /api/v1/public-views/{id}` (revoke the public link)

Generated CLI: `parcelot public-view list|upsert|update|delete`.

Public, unauthenticated endpoints:

- `GET /api/v1/public/views/{public_id}` — summary and projects covered by
  an active view.
- `GET /api/v1/public/gates/{id}` — one specific gate evaluation, only when
  an active view covers its project; otherwise `404 gate_not_public`.

Authenticated members can open `GET /api/v1/gates/{id}` (CLI `parcelot gate
get`) with their normal project read permission.

## Specific gate links and PR metadata

Policy gate checks, commit statuses, PR comments, and UI links target
`/gates/{evaluation_id}` rather than the generic project page. Publishing a
gate resolves pull request metadata once from the connected forge:

1. If `pr_number` was provided, fetch that PR/MR.
2. Otherwise, on GitHub, use `/repos/{owner}/{repo}/commits/{sha}/pulls` to
   find the associated pull request.
3. Persist `pr_number`, `pr_url`, `pr_title`, `pr_state`, `pr_author`,
   `pr_base_ref`, `pr_head_ref`, `pr_merged`, and `pr_metadata_at` on
   `policy_evaluations` (migration `0077`). Metadata younger than five
   minutes is reused instead of calling the forge again.

Gate text includes the PR number/title where the disclosure policy allows it.
Confidential disclosure keeps vulnerability detail and PR titles out of GitHub
and only emits the verdict, commit/PR number, PR URL, and the specific gate
link. The link note changes from `(sign-in required)` to `(public view
enabled)` when an active public view covers the project.

## UI

- `/public/{public_id}` — branded public view with summary counts, project
  cards, verdict tags, PR references, and gate history links.
- `/gates/{evaluation_id}` — specific gate page with verdict, commit, pull
  request reference, repository, and evidence/redaction state. Unauthenticated
  visitors see an explicit sign-in prompt when the project is not publicly
  shared.
- Settings -> **Public views** — create project, repository, or GitHub account
  views; enable/disable; edit title/subtitle; choose sections; set an optional
  expiry; copy the public link; delete.
- Project detail -> **Settings** — compact project-specific public view
  controls.

Both pages support ink/paper themes and 1440px/390px layouts, and are covered
by Playwright axe checks.
