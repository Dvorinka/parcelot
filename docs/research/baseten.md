# Baseten research: what they do and what Parcelot can take

Researched 2026-12-31 from <https://www.baseten.co/>, <https://www.baseten.co/security/>,
and <https://docs.baseten.co/> (overview, Grid, sandboxes lifecycle, agent setup).

## What Baseten does

Baseten is an AI infrastructure platform for model inference, training, and
agent code execution:

- **Model APIs** — hosted OpenAI/Anthropic-compatible endpoints for curated
  frontier and open models.
- **Dedicated Inference** — deploy custom or open models on dedicated GPUs
  with autoscaling, regional placement, logs, metrics, and environment
  promotion.
- **Training** — Loops (managed fine-tuning/RL) and Training Jobs in customer
  containers.
- **Sandboxes** — isolated per-user/per-project agent environments that pause
  to standby when idle and resume on the next request, with explicit
  expiration policies (`TTL_MAX_AGE`, `TTL_IDLE`, absolute `DATE`).
- **Grid** — an organizational control layer for coding agents: team routes
  (direct model or auto classifier route), provider connections, monthly
  member/team spend limits, short-lived credentials, service accounts, and
  usage tracking by team/developer/model/provider.

Their security and agent story emphasizes zero data retention by default,
SSO/RBAC/service accounts, regional deployment, trust-center evidence,
LLM/agent tooling (MCP servers plus an installable skill, agent-friendly CLI
with non-interactive `--wait`, `--output json`, `--jq`), and documentation
available as Markdown/`llms.txt`.

## What is relevant to Parcelot

Parcelot and Baseten solve different domains (dependency security control plane
vs AI inference platform), so GPU serving, model training, and inference APIs
do not transfer. The useful patterns are operational:

1. **Explicit expiry for shared ephemeral exposure — adopted.** Baseten's
   sandbox expiration policies (`TTL_MAX_AGE`, `TTL_IDLE`, absolute date) are a
   good model for opt-in public sharing: exposure should end automatically
   even if an operator forgets to toggle it off. Parcelot public views now
   support an optional `expires_at`; expired views return 404 without deleting
   the configuration, and the UI exposes the expiry field and shows the expiry
   on the public page. See [public-views.md](../operations/public-views.md).
2. **Team-scoped AI routing and budgets — candidate.** Grid's combination of
   direct/auto routes, per-team provider connections, and member/team monthly
   spend caps maps onto Parcelot's existing optional AI provider and policy
   surface. Parcelot already has encrypted provider keys, org/project policy
   scopes, token/USD budgets, and hard stops. A future slice could add named
   routes with deterministic fallback/auto selection per use case and
   per-team budgets; this would be a larger change than the current slice and
   is not implemented here.
3. **Agent-friendly documentation and setup — mostly already present,
   incremental.** Parcelot already serves `llms.txt`,
   `/.well-known/agents.json`, MCP tools/resources, and generated CLI JSON
   output. Baseten also offers Markdown copies of every docs page and a docs
   MCP server. A small future improvement would be serving docs chapters as
   Markdown endpoints (`/docs/<path>.md`) and a read-only docs MCP resource.
4. **Trust-center evidence and concise status/security pages — already
   aligned.** Parcelot has `docs/operations/trust-center.md`, a `/docs` reader,
   and honest gap statements. No code change taken from this beyond using the
   same principle of least exposure for public views.

## Implemented in this slice

- Optional expiring public views (`expires_at`) modeled on Baseten sandbox
  lifecycle expiration: clear in the admin UI, enforced server side on every
  public read, and covered by a dbtest that expires a view and confirms both
  the public view and specific gate endpoints return 404.

## Sources

- <https://www.baseten.co/>
- <https://www.baseten.co/security/>
- <https://docs.baseten.co/overview>
- <https://docs.baseten.co/grid/overview.md>
- <https://docs.baseten.co/sandboxes/lifecycle.md>
- <https://docs.baseten.co/agent-setup.md>
