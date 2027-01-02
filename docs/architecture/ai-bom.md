# AI-BOM & MCP/Skill Security Scanner

Parcelot inventories AI/ML SDKs, model artifacts, MCP server configs, and agent skill markdown files into CycloneDX 1.6 ML-BOM components and enforces static security rules `PARCELOT-AI-001`..`007` (migration `0089`).

## Rules

- `PARCELOT-AI-001` (HIGH): unpinned `npx`/`uvx` MCP server package launch.
- `PARCELOT-AI-002` (CRITICAL): hardcoded secret or literal credential in MCP server env config (values are always redacted).
- `PARCELOT-AI-003` (HIGH): broad filesystem or shell capability flags (`--allow-all`, `--dangerously`, unrestricted root/shell).
- `PARCELOT-AI-004` (CRITICAL): prompt-injection instruction patterns in `SKILL.md` / `.agents/skills/*.md`.
- `PARCELOT-AI-005` (HIGH): plaintext `http://` remote MCP server endpoint (non-loopback).
- `PARCELOT-AI-006` (HIGH): unsafe pickle-based model weight format (`.pt`, `.pth`, `.pkl`); prefer `safetensors` or `GGUF`.
- `PARCELOT-AI-007` (CRITICAL): tool-poisoning or sandbox-bypass directives in skill files.

## API & Console Surface

- `POST /api/v1/aibom/scan`
- `GET /api/v1/aibom/components`
- `GET /api/v1/aibom/findings`

View inventory and findings under `/security?tab=aibom`.
