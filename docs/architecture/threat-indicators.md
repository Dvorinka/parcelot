# Threat indicator and feed scanning (`P24-09`)

`internal/threatioc` extracts canonicalized `domain`, `url`, `ip`, and `sha256`
indicators from repositories and artifacts while filtering benign/local noise
(`localhost`, loopback/RFC1918 IPs, `example.com`, `w3.org`, `spdx.org`).

Matching is strictly exact by canonical value against tenant-local feeds; news
text never auto-links without an explicit identifier. Expired indicators remain
visible with `stale=true` so feed freshness stays honest.

Migration `0085_threat_indicators.sql` adds `threat_indicator_feeds`,
`threat_indicators`, and `threat_indicator_matches`.
