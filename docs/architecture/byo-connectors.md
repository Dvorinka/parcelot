# Bring-your-own-key threat connectors

Parcelot supports tenant-local BYO-key connectors for Patchstack Threat
Intelligence API, Snyk vulnerability feeds, Socket package issue feeds and Gen
Digital threat-intel feeds. Connector code lives in `internal/connectors`; secrets
are sealed with `PARCELOT_SECRET_KEY`; data is stored per organization and
deleted immediately when the connector is disconnected.

## Contract

- `internal/connectors.Provider` is the provider interface metadata: key, name,
  default base URL, adapter path, auth style, license and attribution.
- `BuildRequest` places customer API keys only in request headers (never URLs).
  `Fetch` bounds response reads to 8 MiB, normalizes at most 10,000 items,
  rejects records without a bounded external identifier, and never includes the
  API key in errors.
- `Parse` preserves each raw provider record as JSON with its SHA-256 digest,
  plus normalized external id, title, summary, severity, package name,
  ecosystem, aliases, fixed versions and evidence URL. All adapters use flexible
  field aliases for provider response variants; recorded fixtures for all four
  providers live in `internal/connectors/testdata/`.
- Every stored item carries `license`, `redistribution_class`
  (`tenant_local_no_redistribution`) and `provenance` (`provider`,
  `provider_name`, `license`, `attribution`, `base_url`, `fetched_at`,
  `data_scope=tenant_local`, `source=customer-supplied BYO credentials`).
- Base URLs are validated: HTTPS required except loopback/local hosts, no
  credentials, no query/fragment, and cloud metadata hosts are refused.

## Storage and retention

Migration [`migrations/0080_byo_connectors.sql`](../../migrations/0080_byo_connectors.sql) adds `byo_connectors` (one row per
organization/provider, sealed `api_key_ciphertext`/`api_key_nonce`) and
`byo_connector_items` (tenant-local normalized records with raw evidence and
provenance, `ON DELETE CASCADE` from the connector). Disconnecting a connector
(`DELETE /api/v1/connectors/{id}`, UI **Integrations -> Connectors ->
Disconnect**) deletes the connector and all of its tenant-local items
immediately and returns `deleted_items`. Failed syncs keep the previous
successful items and record error status without exposing key material.

## API, CLI, MCP and UI

- `GET /api/v1/connectors` — tenant connectors and provider catalog (no secrets).
- `POST /api/v1/connectors` — admin create with write-only `api_key` (sealed).
- `GET /api/v1/connectors/{id}` and `GET /api/v1/connectors/{id}/items` — bounded
  read of connector state and stored items.
- `POST /api/v1/connectors/{id}/sync` — fetch with the sealed key and replace
  tenant-local items atomically.
- `DELETE /api/v1/connectors/{id}` — disconnect and delete tenant data.
- CLI commands are generated from the OpenAPI catalog (`parcelot connector
  list|get|create|items|sync|delete`). MCP exposes read actions through
  `parcelot_search_automation` and write actions through
  `parcelot_config_actions` (preview-first with `confirm=true`). The web console
  renders the Connectors tab under Integrations with create, sync, item viewing
  and confirmed disconnect.

## Tests

- `internal/connectors`: recorded fixture parsing for all four providers,
  auth-header and URL shape checks against loopback test servers, provenance
  stamping, key redaction on upstream errors, and base-URL/payload validation.
- `internal/api` dbtest `TestBYOConnectorSealedKeySyncProvenanceAndDisconnectDeleteDB`:
  key sealing/decryption, no secret in responses, duplicate/provider/base-URL
  rejection, sync item storage and provenance, failed-sync preservation,
  cross-tenant isolation and cascade deletion on disconnect.
