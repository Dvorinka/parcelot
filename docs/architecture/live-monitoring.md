# Live monitoring and passive `parcelot-sensor`

Phase 29 adds observation-first live posture checks, verified asset scoping,
bounded IDS/WAF/syslog normalization, correlated "exposed now" alerts, and the
optional strictly passive 8th binary `parcelot-sensor` (migration `0095`).

## Authorization rule

Every active or scheduled check (`POST /api/v1/live/assets/:id/check`) fails
closed with `403 asset_unverified` and records an audit event until ownership
verification is recorded and unexpired.

## Supported checks and normalizers

- **Email posture** (`internal/livemon/email.go`): SPF lookup-limit & `+all`,
  DMARC policy/alignment, weak DKIM RSA hint, MTA-STS, TLS-RPT, and bounded
  external-entity-disabled DMARC aggregate XML parsing (`POST /api/v1/live/dmarc-reports`).
- **DNS posture** (`internal/livemon/dns.go`): drift diff, dangling CNAME /
  subdomain takeover hints, CAA, and DNSSEC status.
- **Live app posture** (`internal/livemon/app.go`): read-only `HEAD` probe via
  `egress.WrapTransport` (honors `PARCELOT_OFFLINE_MODE`), TLS version/expiry,
  `X25519MLKEM768` hybrid detection, HSTS, CSP, and `X-Content-Type-Options`.
- **Log ingest** (`internal/livemon/logingest.go`): deduplicated normalizers
  for Syslog, CEF, LEEF, Suricata EVE JSON, and Zeek JSON.
- **Passive sensor** (`cmd/parcelot-sensor`, `internal/sensor/`): metadata-only
  detection for ARP gateway MAC change, duplicate IP, rogue DHCP, unexpected
  DNS resolver/answer mismatch, and rogue IPv6 RA, plus AES-256-GCM encrypted
  Ed25519-signed offline spooling and read-only Linux `dpkg`/`apk` host OS
  inventory. `TestSensorIsStrictlyPassive` guards against raw-socket transmit
  or packet injection calls.
