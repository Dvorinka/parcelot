# Opt-in attack-surface scanner modules (`P24-10`)

`internal/attacksurface` provides 7 read-only, Artemis-inspired exposure checks:
`dns_email_posture`, `tls_config`, `exposed_vcs`, `directory_index`,
`security_headers`, `dangling_dns`, and `cms_exposure`. No brute-force or
exploit modules ship.

## Safety controls

- Opt-in disabled by default per organization (`attack_surface_settings.enabled=false`).
- Global kill switch returns `409 kill_switch_active`.
- Verified, non-expired scope required (`dns_txt`, `http_file`, or `signed_allowlist`); out-of-scope or unverified targets fail closed (`403 scope_not_verified`) and are audited.
- Per-target mutex lock (`409 target_scan_locked`), bounded RPM rate limiter (`429 rate_limited`), custom User-Agent (`Parcelot-AttackSurface/2.5.0`), and 64 KiB response cap.
- Outbound HTTP honors `egress.WrapTransport` so `PARCELOT_OFFLINE_MODE` blocks public hosts.

Migration `0086_attack_surface_modules.sql` adds `attack_surface_settings`,
`attack_surface_scopes`, and `attack_surface_scans`.
