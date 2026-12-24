# ADR 0001: initial Parcelot stack

Status: accepted, 2026-12-03.

Decision: Go 1.27, Gin, pgx/v5, PostgreSQL 16, goose, React 19, Vite,
TypeScript 5.9, Tailwind 4, TanStack Query, pnpm, OpenAPI-generated frontend
types, Docker Compose.

Rationale: this stack is small enough for a self-hosted control plane, has
mature PostgreSQL and HTTP tooling, embeds the React bundle in the API binary,
and builds a static CLI binary for disconnected CI and air-gapped deployments.
TypeScript 5.9 is pinned because `openapi-typescript` currently declares
`typescript ^5.x`; TypeScript 7 breaks its compiler API usage.

Data access: direct pgx/sql queries in `internal/store` keep the dynamic query
surface explicit and inspectable without a code-generation step. Revisit
generated query layers if schema and query volume make manual scanning
error-prone; this is not a permanent rejection.

Revisit points: frontend generator peer ranges, PostgreSQL-specific features
that could complicate portability, and query-layer generation once the schema
stabilizes. Deployment stays Compose-first with Helm and systemd supported as
alternatives.
