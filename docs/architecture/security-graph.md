# Unified security graph (`P24-05`)

`internal/secgraph` builds deterministic `parcelot.secgraph.v1` attack-path
graphs joining:

`project -> package -> advisory -> image -> deployment -> runtime_workload -> owner`

Each path includes `reachability`, `reachability_tier`, `kev_exploited`,
`production_exposed`, `runtime_live`, `attestation_status`, a deterministic
`risk_score`, and UI/evidence links.

## Endpoints and surfaces

- `GET /api/v1/security-graph` (`parcelot graph query`, MCP `parcelot_search_risk:security_graph`)
- `GET /api/v1/projects/{id}/security-graph` (`parcelot project graph`, MCP `parcelot_get_project:security_graph`)
- Supports `project_id`, `severity`, `reachable_only`, `production_only`, `kev_only`, `owner`, `limit` (1..200), and `format=json|dot` (`text/vnd.graphviz`).
- Board lens **Reachable in production** queries `reachable_only=true&production_only=true` and renders the full chain and evidence links in the inspector.

## Measured latency

- Seeded 7-hop chain query (`TestSecurityGraphSevenHopChainDOTAndACLDB`): `12.31 ms` (bounded CTEs + pre-indexed Go maps, zero Cartesian SQL joins).
- 200-project portfolio measurement is scheduled in the Wave D benchmark pass.
