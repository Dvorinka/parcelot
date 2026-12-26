# Support

## Documentation

The full Parcelot documentation lives in this repository and is also built into
every deployed instance at `/docs` for offline search:

- Overview and quickstart: [README.md](README.md)
- Production deployment and environment variables: [docs/operations/production-runbook.md](docs/operations/production-runbook.md)
- Scan, update, and agent workers: [docs/operations/workers.md](docs/operations/workers.md)
- Enterprise SSO, SAML, SCIM, SIEM, and compliance: [docs/operations/enterprise.md](docs/operations/enterprise.md)
- Forges, webhooks, and OCI registries: [docs/integrations/providers.md](docs/integrations/providers.md)
- Standalone and connected CLI / CI integration: [docs/integrations/ci-cd.md](docs/integrations/ci-cd.md)
- MCP server (27 task-shaped tools, stdio + streamable HTTP, 54 legacy aliases): [docs/mcp.md](docs/mcp.md)

## Bugs and Feature Requests

- Bug reports: [open a bug report](https://github.com/Dvorinka/parcelot/issues/new?template=bug_report.yml)
- Feature requests: [open a feature request](https://github.com/Dvorinka/parcelot/issues/new?template=feature_request.yml)
- Security vulnerabilities: do **not** open a public issue. Follow [SECURITY.md](SECURITY.md).

## Before Filing a Bug Report

1. Check `/api/v1/meta` (or `parcelot version`) and confirm your version and commit SHA.
2. Check `/readyz` and `/api/v1/fleet/status` for database or worker-pool issues.
3. Redact all tokens, cookies, PEM keys, webhook secrets, and private repository data from logs.
4. Note your deployment mode (Compose, Helm, systemd, source build, or standalone CLI).
