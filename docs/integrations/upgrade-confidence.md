# Upgrade confidence facts

Parcelot shows factual context for one proposed package upgrade: semver
distance, target release age, and whether the same upgrade has pull-request
evidence in another tracked repository. It never computes an invented
confidence score, and unknown values are explicit rather than guessed.

The `Updates` inbox candidate list and the repository board inspector
(`/updates`, `/vulnerabilities`) render these facts through
`GET /api/v1/upgrade-confidence`:

```sh
GET /api/v1/upgrade-confidence?ecosystem=npm&package_name=express\
  &from_version=4.18.0&to_version=4.21.0[&exclude_project_id=<uuid>]
```

## Semver distance

`semver_distance` applies `golang.org/x/mod/semver` precedence to the two
versions. `update_type` is `major`, `minor`, `patch`, `none`, `downgrade` or
`unknown`; numeric majors/minors/patches behind are included. A minor bump
below 1.0 is reported as `major` because pre-1.0 minor releases can break.
Versions that are not parseable semver (for example `latest`) have
`parseable: false`, `update_type: unknown` and zero counts.

## Release age

`release_age` is the target version's publication timestamp from its public
package registry (`released_at` RFC 3339 plus `source` host). Results are
cached in `package_release_meta` (migration `0059`). On a cache miss the API
performs one bounded, credential-free HTTPS fetch (10 seconds, 4 MiB body cap,
same-host redirects only), caches a successful timestamp and otherwise returns
`release_age: null` for an honest unknown. Supported registries:

- npm, pnpm, yarn, bun (`registry.npmjs.org` version time map)
- PyPI, uv, Poetry, PDM (`pypi.org` release JSON)
- Go (`proxy.golang.org` `.info` endpoint, case-encoded module paths)
- Cargo (`crates.io` version API)
- RubyGems, Bundler (`rubygems.org` versions API)
- Composer, Packagist (`repo.packagist.org` p2 metadata)
- NuGet (`api.nuget.org` registration API)
- Pub, Dart (`pub.dev` package API)
- Maven (`search.maven.org` version search timestamp; package names use
  `group/artifact`)

Unsupported targets such as container images or GitHub Actions return an
unknown release age without making a network request.

## Other repositories

`other_repositories` lists visible projects in the same organization, excluding
`exclude_project_id`, with the same `(ecosystem, package_name, to_version)`
upgrade:

- `status: merged` comes from a tracked automation pull request recorded as
  merged in `github_automation_items`.
- `status: pr_opened` comes from an update request in `pr_opened` status whose
  target patches or Renovate plan candidates match the upgrade. This means a
  pull request was opened, not that it merged; the UI labels it
  "PR opened ... (not merged)".
- Each record includes `repo_full_name`, `pr_url`, `recorded_at` and `source`.
  When no recorded merge exists the UI states "No merged PR recorded elsewhere".

Facts are read-only: no repository/package code runs in the API, the fetcher
sends no credentials and reads only public metadata, and failures degrade to
explicit unknown values.
