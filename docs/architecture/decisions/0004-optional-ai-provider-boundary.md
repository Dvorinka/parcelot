# ADR 0004: Optional AI provider boundary

Status: accepted (2026-12-31). Implementation slices are Phase 32 / `P32-*` in
the competitive superiority plan.

## Context

Users want optional AI assistance that improves triage explanations, PR and
issue drafting, threat/news analysis, codebase context, and remediation
guidance. Some deployments must never send data to a model provider; others
want local models, or OpenAI-compatible endpoints, or predefined SaaS
providers. Parcelot must stay fully deterministic and usable with no provider
configured, and must not let model output alter evidence or trigger writes.

## Decision

1. AI is an optional, disabled-by-default enhancement layer behind an explicit
   org -> project -> use-case opt-in.
2. Provider connections are org-scoped, with API keys sealed under
   `PARCELOT_SECRET_KEY`, write-only in every surface, and validated endpoints.
   Predefined presets, OpenAI-compatible, Anthropic, Gemini, Azure OpenAI, and
   local endpoints share one normalized adapter interface in `internal/ai`.
3. Model output is stored separately as an AI-generated artifact with explicit
   citations to findings/evidence and an "AI-generated, not evidence" label. It
   never overwrites raw evidence, severity, findings, VEX, policy verdicts, or
   audit records, and never performs writes, approvals, or merges by itself.
4. Every call is metered with tokens and cost (pricing version/provenance shown;
   unknown cost labeled) against atomic token/cost budgets at org, project,
   use-case, day/month, and per-request scope. Hard stops block calls visibly.
5. Security: repository/advisory/news text is untrusted data in delimited
   prompt blocks; model output is parsed strictly and untrusted; secrets and
   sensitive fields are redacted before sending; offline mode allows local
   providers only; raw prompts are not stored by default.
6. The CLI/MCP path with a user's own coding agent remains an equivalent
   zero-provider route; no feature requires an AI provider.

## Consequences

- Existing installations and tests are unaffected; zero providers means zero AI
  calls or extra egress.
- New modules: `internal/ai` adapters, provider/secrets store, usage ledger,
  async analysis jobs, scoped policies/budgets, UI/CLI/MCP surfaces, and evals.
- Provider-specific quirks stay inside adapters; pricing is data with a source
  and version, not hardcoded truth.
- This ADR supersedes the earlier placeholder bullet for Option 0009 in the
  competitive plan's ADR backlog.
