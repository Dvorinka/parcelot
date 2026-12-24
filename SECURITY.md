# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `2.0.x` | Yes |
| `< 2.0` | No |

Security fixes ship on the latest `2.0.x` release and `main`. Self-hosted
installations should track the newest tagged release (`v2.0.x`) and pull
corresponding GHCR images (`ghcr.io/dvorinka/parcelot-*`).

## Reporting a Vulnerability

Do not open a public GitHub issue for an exploitable vulnerability. Report
issues privately through GitHub Private Vulnerability Reporting:

- [Open a private security advisory](https://github.com/Dvorinka/parcelot/security/advisories/new)

Include:

- affected version or commit SHA;
- deployment mode (Compose, Helm, systemd, source build, or standalone CLI);
- clear reproduction steps;
- whether exploitation requires authentication, worker access, or forge access;
- relevant logs with tokens, keys, cookies, and private repository data redacted.

## Response Expectations

Maintainers aim to acknowledge valid reports within 72 hours, assess severity
and affected boundaries, and coordinate disclosure and patch release notes once
a fix is verified.

## Security Scope

Parcelot handles repository credentials, immutable scan artifacts, and
vulnerability evidence. High-priority findings include:

- credential or secret disclosure across API responses, logs, or artifacts;
- artifact digest/size integrity bypass;
- sandbox escape or unintended egress from `parcelot-scan-worker` / `parcelot-sandbox`;
- webhook HMAC/token verification bypass;
- cross-organization or project ACL authorization bypass;
- remote code execution in `parcelot-api` or workers;
- SSRF bypass in outbound notifications, intelligence mirrors, or SIEM sinks.

The default Linux `bubblewrap` isolation backend enforces namespaces, seccomp
filtering, zero capabilities, bounded `noexec` tmpfs disk, and cgroup
memory/PID/CPU limits, with documented single-host Linux prerequisites. Review
[docs/architecture/scan-worker.md](docs/architecture/scan-worker.md) before
treating it as a multi-tenant hypervisor boundary.
