# Parcelot Security Architecture and Hardening Invariants

Parcelot is security software. Its default posture across control plane, isolated workers, credential brokerage, and deployments is fail-closed.

## Authentication, Sessions & Tokens

- **Password hashing & verification**: Passwords use Argon2id (`64 MiB`, `t=3`, `p=2`, 16-byte salt) with constant-time digest comparison and a `1024`-byte upper bound (`auth.MaxPasswordBytes`) to avoid hashing CPU DoS. Malformed PHC strings or parameters outside the supported Argon2id bounds fail closed. Login failures for unknown accounts run `auth.VerifyDummyPassword` against an identical Argon2id parameter profile so timing does not enumerate registered emails.
- **Sessions & CSRF**: Browser sessions use opaque 256-bit SHA-256-hashed cookies with `HttpOnly`, `SameSite=Lax`, and `Secure` in production. State-changing browser requests enforce strict `Origin` matching against `PARCELOT_ALLOWED_ORIGINS` outside development.
- **API tokens & Device auth**: API tokens (`parcelot_*`) store only their SHA-256 hash server-side and enforce `read`, `write`, `agent:write`, and `admin` scopes (`cliToken` grants `admin` only to org `admin`/`owner` users; non-admins cannot mint `admin`-scoped tokens; expiries are bounded to `0–365` days). CLI browser device auth (`parcelot_device_*` / `/auth/device/approve`) requires an interactive session (bearer tokens cannot approve device grants) and seals single-use pickup tokens with AES-256-GCM.
- **Bounded rate limiters**: Login, CLI token, device authorization start, and device poll endpoints apply sliding-window per-key rate limiters with automatic expired-bucket cleanup and a bounded key table (`4096` keys max) to prevent memory exhaustion.
- **Production fail-closed startup**: Outside `PARCELOT_ENV=development`, `config.Load()` rejects empty, invalid-length, or development-default `PARCELOT_SECRET_KEY` values and rejects the development `PARCELOT_BOOTSTRAP_PASSWORD` or passwords shorter than 12 characters.

## Authorization & Repository ACLs

- **Role hierarchy & team ACLs**: Organization roles (`owner` > `admin` > `member`) combine with repository-scoped team grants (`read`, `triage`, `maintain`). `WithProjectViewer` filters every org-wide query (projects, scans, updates, remediation plans, risk acceptances, SBOMs, dependency index, intelligence matches, portfolio reports).
- **Least-privilege GitHub App**: The manifest requests `contents`, `issues`, and `pull_requests` write plus `metadata` read because fix PRs and issue automation are explicit product features; operators that only sync repositories can remove the write scopes in GitHub App settings. App JWT assertions are RS256, valid for 9 minutes with `iat` backdated 1 minute, and installation access tokens are reused only until one minute before GitHub's expiry. Shared apps require OAuth client credentials, and install callbacks verify the installing user's access to the installation. Per-attempt installation tokens minted by the credential broker are uncached, scoped to a single repository, revoked on completion/cancellation/TTL expiry, and forbidden from requesting `workflows`, `actions`, `administration`, `secrets`, `organization_secrets`, or `environments`.

## HTTP Surface, SSRF & Webhook Protections

- **HTTP hardening headers**: Every response carries `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cross-Origin-Opener-Policy: same-origin`, `X-Permitted-Cross-Domain-Policies: none`, and CSP including `object-src 'none'`. API responses set `Cache-Control: no-store` and `Pragma: no-cache`; HTTPS production responses include `Strict-Transport-Security: max-age=31536000; includeSubDomains`.
- **Bounded server timeouts**: `parcelot-api` configures `ReadHeaderTimeout=10s`, `IdleTimeout=60s`, `MaxHeaderBytes=1 MiB`, and `16 KiB` auth JSON body limits.
- **GitHub webhooks**: Requests without a `sha256=` `X-Hub-Signature-256` header or exceeding `2 MiB` are rejected before touching PostgreSQL webhook secrets; HMAC-SHA256 verification runs via `hmac.Equal` and rejects empty signing secrets. Verified deliveries are persisted with a provider/app/delivery scope before asynchronous processing; duplicate deliveries and concurrent replay requests are idempotent, and admin replay accepts an optional idempotency key.
- **SSRF & redirect protection**: Webhook delivery (`internal/notifications`) and intelligence sync (`internal/intel`) block link-local, multicast, unspecified, IPv4-mapped IPv6 bypasses, CGNAT (`100.64.0.0/10`), and cloud metadata endpoints (`169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`, `metadata.google.internal`, `metadata.goog`, `instance-data`, `metadata`). Notification deliveries refuse all redirects and revalidate resolved IPs on dial; intelligence fetches cap redirects at 5 hops, reject HTTPS-to-HTTP downgrades and blocked hosts, and strip `Authorization`, `apiKey`, and `Cookie` on cross-host redirects.

## Isolated Execution, Secrets & Containers

- **No untrusted execution in `parcelot-api`**: Repository contents, package managers, scanners, Renovate, and AI agents execute strictly in separate workers (`parcelot-scan-worker`, `parcelot-update-worker`, `parcelot-agent-worker`).
- **Bubblewrap & cBPF seccomp**: `parcelot-sandbox` is the default scan backend and enforces unprivileged user/net/mount namespaces, `cap-drop ALL`, `noexec` `/work` tmpfs, read-only engine DB mounts, bounded output copy-out, and cBPF seccomp filters blocking `io_uring_setup`, `keyctl`, and `ptrace`.
- **Archive & artifact integrity**: Repository archives pass bounded streaming gzip/tar sanitization (`SanitizeRepositoryArchive`: regular files only, symlink/device/`.git` stripping, traversal guards). Artifacts (local or AWS SigV4 S3 object store) verify SHA-256 and exact byte length before streaming with allowlisted `Content-Type` and `Content-Disposition: attachment`.
- **Secret sealing & redaction**: GitHub App PEMs, webhook secrets, notification webhook URLs/secrets, brokered grants, and CLI pickup tokens are AES-256-GCM sealed (`secrets.Cipher`). The cipher requires a 32-byte key, a fresh nonce per seal, an exact-size nonce on decrypt, and at least an authentication tag's length of ciphertext; any mismatch fails closed. Secret-detection observations and logs always enforce `"[redacted]"` markers and never persist raw secret bytes.
- **Hardened container images & Compose**: Production containers run as non-root UID `10001` (API) or `1000` (worker) with `ca-certificates`, frozen pnpm lockfiles, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `noexec` tmpfs, and memory/PID limits.

## Contributor Checkpoints

- Use parameterized SQL only; treat all repository, package, SBOM, advisory, and intelligence payloads as untrusted input.
- Never log tokens, private keys, webhook secrets, or `Authorization`/`Cookie` headers.
- AI output is evidence about the model's interpretation, never verified fact or automatic merge authority.
- Suppressions and risk acceptances require actor, justification, bounded scope, expiry, and immutable audit linkage.
