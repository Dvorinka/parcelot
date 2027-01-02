# Parcelot competitive superiority plan

Status: Phases 21-32 core programme implemented across migrations `0001`..`0097`
(2027-01-02); `R-02` and `R-03` remain owner-blocked. Gap-analysis baseline:
Parcelot build `2.3.0`; current repository: build `2.4.0`, schema
`0001`..`0097`, 8 binaries, 27 task-shaped MCP tools (+54 legacy aliases).
Research access date: 2026-12-31.
Research is point-in-time from official product pages, documentation, and
repositories. Vendor marketing numbers are attributed as vendor claims, not
independently verified.

This document reviews six named products - Gen Digital, Socket, Snyk, Aikido,
Patchstack, and CERT Polska Artemis - plus the adjacent leaders Parcelot already
competes with or integrates. It then turns the findings into a phased,
executable plan with measurable acceptance gates.

Read this with:

- [roadmap.md](roadmap.md) - shipped state and the CFG settings workstream.
- [competitive-analysis.md](../research/competitive-analysis.md) and
  [product-opportunities.md](../research/product-opportunities.md) - earlier
  positioning decisions.
- [architecture/overview.md](../architecture/overview.md) - trust boundaries
  and data model.
- [research/licensing.md](../research/licensing.md) - data and engine license
  constraints.

---

## 1. Verdict

No reviewed product combines all six of these in one installable,
self-hostable system:

1. evidence-first, continuous dependency intelligence across every forge;
2. prevention at install time, not only detection after merge;
3. multi-engine scanning and remediation orchestration through strict isolation
   boundaries;
4. a fully offline/air-gapped path with signed data bundles and provenance;
5. agent-safe operations through UI, CLI, REST/OpenAPI, and MCP with the same
   permissions and audit;
6. open source, MIT core, no mandatory SaaS account, no telemetry.

Each competitor is genuinely stronger than Parcelot in at least one dimension
today:

| Competitor | Where they are ahead of Parcelot 2.3.0 | What Parcelot must close |
| --- | --- | --- |
| Gen Digital | Consumer-scale telemetry, agent runtime safety standard (AARTS), skill scanning, threat research lab | AARTS-compatible agent guard, AI/skill/MCP inventory and scanning |
| Socket | Malicious-package signal corpus (vendor claims 85+ signals, 10k+ attacks blocked weekly) and install-time Firewall/proxy across many ecosystems | Open, explainable package-risk signals, sandboxed detonation, install-time `parcelot shield` |
| Snyk | Broad first-party engines (SAST, secrets, containers, IaC, DAST), curated vuln DB, AI-SPM/Agentic AppSec/AutoFix, broker | Generic SARIF/engine ingestion and correlation, grounded optional assistant, staged remediation campaigns |
| Aikido | All-in-one code/cloud/attack/protect surface, AutoTriage/AutoFix, reachability/EPSS/breaking-change, broker/on-prem scanning, agent-facing `llms` endpoints | Broader context (code + artifact + runtime), machine-readable agent discovery, trust/compliance evidence |
| Patchstack | First-hand vulnerability research, RapidMitigate virtual patching rules, exploitability/patch priority, Threat Intel API | Delta-driven early warning, watchtower, optional mitigation-rule generation, BYO-key connector |
| Artemis | Plug-and-play module architecture, human-readable reports, rate-limited safe scanning, HTTP API, Prometheus | Signed module protocol, plugin ecosystem, report quality bar, per-target safety controls |

Adjacent leaders (Dependency-Track, Endor Labs, Semgrep, Mend/Renovate, GitHub
Advanced Security, Wiz, OSV-Scanner/Syft/Grype/Trivy) reinforce two rules
already in Parcelot's strategy:

- integrate proven engines through isolation boundaries instead of reimplementing
  them;
- own the control plane, evidence ledger, provenance, policy, and lifecycle -
  that is where vendors become interchangeable and where Parcelot can be
  strictly better.

**Thesis:** Parcelot becomes superior by being the open, sovereign, verifiable
control plane that can use the others' data and engines without depending on
them. Superiority is claimed only with a measured gate per dimension.

### 1.1 What "superior in every way" means here

"Superior" is defined as winning on named, measurable outcomes. Where a
competitor has a proprietary data moat (Socket's malware corpus, Snyk's curated
database, Patchstack's first-hand WordPress research, Gen's consumer telemetry),
Parcelot will not pretend to out-collect them. It wins by:

- open, local, versioned data with license and provenance per source;
- composable BYO-key connectors so a customer can use licensed vendor data
  inside a sovereign control plane;
- deterministic, explainable signals instead of opaque scores;
- evidence quality grading (L1-L4, verification, counterevidence, gaps) that
  the other tools mostly do not expose;
- full parity across UI, CLI, REST/OpenAPI, and MCP under one permission model;
- offline/air-gap operation, signed bundles, and zero mandatory egress;
- MIT core with a documented plugin boundary.

Where Parcelot cannot beat a vendor's raw data, it must win on trust, control,
deployment, integration, lifecycle, and proof. This is a positioning promise
that can be tested, not a slogan.

---

## 2. Competitor reviews

### 2.1 Gen Digital (gendigital.com, Agent Trust Hub, AARTS)

**What they do.** Gen Digital is the consumer security company behind Norton,
Avast, LifeLock, MoneyLion, and Engine. Its relevant 2026 work for Parcelot is
the **Agent Trust Hub** (`ai.gendigital.com/agent-trust-hub`) and Gen Threat
Labs:

- **Sage** - checks dangerous commands, malicious URLs, and credential leaks
  before an AI agent executes them.
- **Skill Scanner** - checks OpenClaw-style agent skills for security threats
  and shows what they can access before running.
- **Agent VPN** - isolated egress containers for agent traffic.
- **AI Privacy Checker** - privacy ratings for AI apps.
- **AARTS** (`github.com/gendigitalinc/aarts`) - open draft standard v0.1 for
  AI agent runtime safety: host, adapter, security-engine roles; 19 hook points
  across session, prompt lifecycle, tool execution, plugin/skill loading,
  sub-agents, memory, and output; canonical tool taxonomy; structured verdicts
  (allow/deny/ask, category, severity, confidence, explanation); conformance
  levels L1-L3; fail-open default for dev tools, with enterprise profiles under
  discussion.
- **Gen Threat Labs research** - public threat research and a Fearless Planet
  Index; consumer-scale telemetry (vendor claims 500M+ users, 5T inferences per
  year).

**Enterprise readiness.** Strong consumer brand and research credibility; not
an AppSec control plane for repositories. AARTS is vendor-neutral and explicitly
invites security engines to implement it.

**Take:**

- Implement an AARTS-compatible security engine and adapters for agent hosts
  (Claude Code, Codex, Cursor, OpenCode, generic MCP) as a first-class Parcelot
  capability.
- Scan skills/plugins/MCP configurations for capability exposure and trust
  source before use; tie this to the package inventory.
- Treat agent runtime events as evidence in the same ledger as scans, with the
  same audit and policy model.
- Learn from their fail-open/fail-closed lesson: make policy explicit per
  environment; enterprise profile defaults to fail-closed where appropriate.

**Do not copy:**

- Consumer product surface, identity/credit products, VPN, or AI privacy
  scoring.
- Closed telemetry collection.

**How Parcelot beats it exceed:** Parcelot is the open control plane where
agent-runtime decisions are connected to dependency, image, deployment, and
code evidence; Gen's tools are standalone consumer/agent utilities.

---

### 2.2 Socket (socket.dev)

**What they do.** Developer-first supply-chain security:

- **Malicious package detection** based on package behavior and metadata
  signals (vendor claims 85+ signals, 300k+ unique threat detections, 10k+
  attacks blocked per week, 1.5M repositories protected).
- **Socket Firewall (`sfw`)** - install-time interception as CLI, proxy, or
  network-level deployment; policy allow/warn/block; ecosystems include npm,
  pnpm, yarn, bun, pip, uv, poetry, cargo, Go, Maven/Gradle, RubyGems,
  Bundler, NuGet, Composer, PHP, Swift, Dart, Elixir, GitHub Actions, Chrome
  extensions, Hugging Face, OpenVSX, skills.sh, and more.
- **GitHub App/PR alerts** on new and updated dependencies.
- **Reachability** in three tiers (dependency-level, precomputed function-level,
  full application reachability via CLI/Action) with claimed false-positive
  reductions.
- **Dependency Search** with explainable sub-scores: Supply Chain Security,
  Quality, Maintenance, Vulnerability, License.
- Enterprise: central deployment, telemetry, policy management, custom
  allow-lists; proprietary SaaS with free local tier.

**Enterprise readiness.** Strong developer-tool adoption and CI integration;
still SaaS/proprietary, with the deepest value in their hosted threat
intelligence and centralized dashboard.

**Take:**

- Install-time gate with warn/block policy and offline decision cache.
- Multiple ecosystem coverage including non-package artifacts (GitHub Actions,
  browser extensions, AI model/skill registries).
- Explainable component sub-scores instead of one opaque number.
- Package risk pages with full signal evidence.

**Do not copy:**

- Opaque proprietary corpus claims; no "85 signals" marketing without our own
  measured, documented rule list.
- A hosted-only architecture.

**How Parcelot beats it:** open signal definitions with evidence per signal;
runs fully self-hosted/offline; same risk decisions feed the SCA board,
remediation, policy gates, SIEM, CLI, and MCP; licensed Socket data can be
ingested through a BYO-key connector when a customer wants it.

---

### 2.3 Snyk (snyk.io)

**What they do.** AI Security Platform built on deterministic engines (SCA,
SAST, secrets, container, IaC, DAST) plus curated security intelligence, and
the 2026 **Evo** layer:

- **Agentic Development Security (ADS)** - validate external tools/agents,
  govern agent behavior, secure generated code.
- **AI-SPM** - inventory models, agents, MCP servers, datasets, plugins; risk
  scoring per attacker goal; policy guardrails; plain-language queries.
- **Continuous Offensive Security (COS)** - AI pentesting/red teaming.
- **Agentic AppSec** - agents find business-logic/authz flaws, fix, and
  verify; humans stay on the loop.
- **Agent Fix / AutoFix** in IDE and PR; "generator cannot be the validator"
  framing; cross-tool governance across Claude, Cursor, Copilot, Codex,
  Windsurf.
- Enterprise: broker for private networks, SSO, reporting, policy, broad
  IDE/CI/cloud integrations; SaaS-first, with meaningful APIs often
  enterprise-gated.

**Enterprise readiness.** Very high: analyst leadership, enterprise controls,
AI governance story, deterministic + AI validation narrative.

**Take:**

- Separate deterministic facts from AI/generated interpretation; never let the
  generator be the validator.
- AI-BOM / AI inventory concepts and MCP/skill governance.
- "Ask in plain language, get an actionable answer with evidence" UX.
- Fix validation loop: proposed fix → verification scan/proof → merge gate.
- Cross-tool agent governance as a product surface.

**Do not copy:**

- Rebuilding a full SAST/DAST/model-scanning engine suite from scratch.
- Sending tenant code/prompts to a vendor cloud by default.
- AI claims without reproducible proof.

**How Parcelot beats it:** open source, self-hosted, offline, no credit/seat
friction; deterministic evidence ledger with explicit provenance and freshness;
full API/CLI/MCP parity; optional connectors to Snyk evidence instead of
replacing the customer's existing investment. Parcelot will not beat Snyk's
curated DB or full SAST depth on day one; it must win on control, openness,
auditability, and deployment sovereignty.

---

### 2.4 Aikido (aikido.dev)

**What they do.** Developer-first all-in-one AppSec:

- **/Code:** SCA with reachability, EPSS, breaking-change analysis, SBOMs,
  license risk, malware detection, pre-CVE/zero-day workflows, secrets, IaC,
  containers, AI SAST, AI code quality, AutoTriage, AutoFix, CVE-free
  libraries.
- **/Cloud:** CSPM, VM scanning, container/K8s scanning, cloud asset graph,
  attack paths, runtime sensors, DSPM, hardened images.
- **/Attack:** AI pentesting, DAST, API scanning, attack-surface monitoring,
  continuous pentesting, on-prem pentest machine.
- **/Protect:** runtime in-app firewall (Zen), bot protection, device
  protection, malicious package/browser extension/IDE plugin protection.
- 128+ agents orchestration view (detect/fix/deploy/verify); vendor claims
  50k+ orgs, 100k+ devs, 99% fewer false positives, <3 min finding-to-fix.
- Enterprise: SSO, teams/RBAC, access-restricted dashboards, multi-git-org,
  monorepo splitting, reports, local/on-prem scanning, broker, multi-tenant
  portal, custom SLA; SOC 2, ISO 42001, FedRAMP claims.
- Notable DX: published `llms.aikidosecurity.com` Q&A pages and an agent-desk
  API for AI assistants to ask product questions.

**Enterprise readiness.** High; strong consolidation story and compliance
posture; proprietary SaaS with on-prem components.

**Take:**

- Shared application context across code, dependencies, cloud, runtime, and
  attack testing: Parcelot's "security graph" and attack-path views.
- AutoTriage and breaking-change/reachability context next to findings.
- Fix-agent loop with verification and deploy awareness.
- Machine-readable product/agent surface: `llms.txt`, structured Q&A/agent
  discovery, consistent docs for AI agents.
- Local/on-prem scanning and broker patterns for internal resources.

**Do not copy:**

- Full cloud CNAPP, AI pentesting, device protection, bot protection, or runtime
  firewall as core Parcelot scope. Integrate or emit evidence instead.
- Credit-based breadth without depth.

**How Parcelot beats it:** MIT core, complete self-hosting and air-gap, open
evidence and rule formats, process-isolated worker boundary, and CLI/API/MCP
parity. Aikido is a broad closed platform; Parcelot is the open control plane
with plugins and connectors, so a team can assemble equivalent coverage without
vendor lock-in.

---

### 2.5 Patchstack (patchstack.com)

**What they do.** Application security platform focused on the full open-source
vulnerability lifecycle, strongest in WordPress and expanding to Node.js and
AI-built apps:

- **Vulnerability research / database** - first-to-know advisories, CNA
  activity, bug bounty and managed VDP.
- **RapidMitigate** - vendor claims 21k+ targeted mitigation rules deployed to
  affected packages/sites only, blocking exploitation attempts without code
  changes until the official patch is applied. Rule anatomy: vulnerability +
  version range + request check + block/log action + expiry when package is
  updated.
- **SCA and alerts** - package monitoring, reachability context, KEV, patch
  priority.
- **Threat Intelligence API** - single/batch lookups (50 products), `/latest`
  rolling feed, advisory detail, fields `cvss_score`, `cve`, `is_exploited`,
  `patch_priority`, `patched_in_ranges`; OpenAPI/Postman/Bruno/LLM-friendly.
- Enterprise/trust: SOC 2, ISO 27001, GDPR, DPA, service status, reseller and
  host plans; pricing per site/app.

**Enterprise readiness.** Strong in hosting/agency/WordPress ecosystem;
targeted virtual patching is a genuinely differentiated capability.

**Take:**

- "First to know" early-warning pipeline and delta feeds with exploitability and
  patch-priority fields.
- Virtual mitigation concept: generate scoped, version-aware rules for existing
  open WAF/ingress engines, log-only by default, approval-gated, auto-expiring.
- Batch/latest API pattern and LLM/OpenAPI-friendly developer surface.
- Clear patch priority semantics combining KEV, EPSS, reachability, and fix
  availability.

**Do not copy:**

- WordPress-only or site-host-only packaging.
- Proprietary rule corpus or unverifiable "fastest" claims.
- Uncontrolled blocking: generated mitigation rules must be opt-in and tested.

**How Parcelot beats it:** language- and forge-agnostic, self-hosted,
open-source, full SBOM/evidence/remediation lifecycle, and open rule artifacts.
Where a customer has Patchstack data, a BYO-key connector can ingest it into
Parcelot alongside OSV/KEV/EPSS.

---

### 2.6 CERT Polska Artemis (github.com/CERT-Polska/Artemis)

**What they do.** Open-source (BSD-3-Clause) modular vulnerability scanner
powering CERT PL's national-scale scanning:

- Modules include subdomain enumeration (`crt.sh`, `gau`, `subfinder`), DNS
  zone transfer, port scanning (`naabu` + `fingerprintx`), VCS exposure,
  directory index, path brute-forcing, admin/WordPress/MySQL/PostgreSQL/FTP/SSH
  brute checks, WordPress/Joomla/Drupal version checks, SPF/DMARC checks,
  dangling DNS, SSL config (extra repo), SQL injection/command injection/LFI
  detectors, Nuclei integration, NTLM recon, Shodan vulnerabilities, SSH bad
  keys.
- Human-readable report generation sent to scanned organizations; BlackHat
  presentations; Google Summer of Code support.
- Safety: per-target locking, configurable rate limits per IP/module.
- Operations: FastAPI REST API with Swagger docs, Prometheus metrics,
  Docker development and test flow, pre-commit formatting, extensive module
  authoring docs.

**Enterprise readiness.** Designed for CERT/government operations at national
scale, not commercial AppSec governance (no SCA/remediation/SSO/SCIM/SIEM
control plane).

**Take:**

- Signed, versioned **module protocol** so third-party detectors can plug in
  without touching `parcelot-api` (process-isolated; manifest declares
  capabilities, inputs, egress, resources).
- Human-readable, claim-guarded reports per repository/package for owners and
  external notifications (Parcelot already has a claim-guarded Markdown export;
  extend the pattern).
- Per-target rate limiting/locking and safe scanning defaults for any active
  module.
- Module authoring docs and example modules as an ecosystem on-ramp.

**Do not copy:**

- Perimeter/web scanning as Parcelot's core (subdomain brute force, port
  scans). If desired, deliver it as optional signed modules, never in the
  default install.
- Experimental-only quality expectations.

**How Parcelot beats it:** Parcelot owns the dependency/artifact/agent supply
chain and enterprise control plane; Artemis's best idea - plug-and-play modules
- becomes a safe, signed, isolated extension point across scanners, signalers,
  and mitigation generators.

---

## 3. Adjacent benchmark set

| Product | Strength to respect | Parcelot response |
| --- | --- | --- |
| Dependency-Track | API-first continuous SBOM/component analysis, Apache-2.0 | Beat on multi-forge ingestion, remediation orchestration, intelligence provenance, agents, CLI/MCP parity |
| Endor Labs | Reachability, upgrade impact, phantom dependencies | Adapter-based reachability tiers; never claim call-graph parity without measured evidence |
| Semgrep | SAST + supply-chain reachability; CE engine | Ingest SARIF/findings via generic adapters, do not bundle rules or reimplement |
| Mend / Renovate | Broad update automation (AGPL) | Keep Renovate behind process boundary; own policy, evidence, campaigns, verification |
| GitHub Advanced Security / Dependabot | Native GitHub baseline | Cross-provider, independent retention, scanner plurality, offline operation |
| Wiz / Aikido Cloud | CNAPP/cloud attack paths | Ingest deployment/cloud evidence and correlate; do not build a CNAPP |
| OSV-Scanner / Syft / Grype / Trivy | Proven scanners | Keep pinned adapters; add more engines through the module/SARIF path |
| OSV / KEV / EPSS / NVD / GHSA / OpenSSF | Open data backbone | Mirror locally with provenance, freshness, deltas, signed snapshots |

---

## 4. Parcelot 2.3.0 baseline and gap map

Shipped today (see README/roadmap for full evidence): cross-forge inventory
(GitHub App/PAT, GitLab, Gitea, Forgejo, Bitbucket, Azure DevOps, generic git,
OCI v2), static parsers for ~20 ecosystems, pinned OSV-Scanner/Syft/Grype/Trivy
adapters, rootless bubblewrap sandbox, leased isolated workers, local mirrors
(KEV, EPSS, OSV, GHSA, NVD, RustSec, Go, OpenSSF malicious, PyPA, optional
research), streaming local OSV mirror + signed air-gap bundles, reachability
for Go/JS/Python (AST), incomplete-scan gating, incremental rescans,
CycloneDX/SPDX SBOM import/export, OpenVEX lifecycle, compliance profiles,
lockfile-regen for 14 ecosystems + Renovate boundary, upgrade confidence,
draft PRs/issues/checks, CODEOWNERS, deployment parsing + cluster workload sync,
propose-first agents, OIDC/SAML/SCIM, SIEM streaming, audit, org policy engine,
evidence quality grading, CWE taxonomy, news feeds, offline searchable docs,
CLI/API/MCP parity, strong React console.

| Dimension | Leader(s) | Parcelot 2.3.0 | Target | Gate |
| --- | --- | --- | --- | --- |
| Self-host/air-gap/offline | Parcelot | Lead | Extend to all new features | Every new feature has offline path and signed data docs |
| Cross-forge | Parcelot | Lead | Keep | No regression in provider matrix |
| Open source core | Parcelot / Artemis / Dependency-Track | Lead | Keep MIT core, signed module protocol | Plugin API docs + license audit |
| Vuln/intelligence breadth | Snyk, Patchstack, OSV | Parity/fast follower | Delta feeds, early warning, BYO-key connectors | Freshness SLO + connector tests |
| Malicious-package defense | Socket, Aikido | Behind (feeds only + install-script heuristics) | Explainable risk signals + detonation + install-time gate | Labeled test set recall/false-positive report |
| Install-time prevention | Socket | Absent | `parcelot shield` CLI/proxy | Block latency p95, offline cache test, policy audit |
| Reachability | Socket, Snyk, Endor, Aikido | Partial (Go/JS/Python AST) | Tiered engines + runtime evidence | Measured false-positive reduction on pinned corpus |
| SAST/secrets/IaC/DAST consolidation | Snyk, Aikido, Semgrep | Partial (Trivy observations + secret walker) | Generic SARIF/engine ingestion + correlation | Same finding deduped across engine + code path |
| AI/agent security | Snyk Evo, Gen AARTS, Aikido Protect | Absent | AI-BOM, MCP/skill scanner, AARTS engine + guard CLI | AARTS L1-L3 conformance tests + host adapter demo |
| Virtual mitigation | Patchstack | Absent | Experimental OSS WAF rule generator | Rule blocks vulnerable request, passes benign suite, log-only default |
| Remediation automation | Aikido, Snyk | Strong (lockfile-regen/Renovate) | Staged campaigns, verification, rollback, auto-merge policy | E2E campaign proof with rollback |
| Compliance/trust artifacts | Snyk, Aikido, Patchstack | Docs present, no external audit | Trust center, evidence packs, self-SBOM/SLSA | Generated evidence pack + verified provenance |
| Plugin/extensibility | Artemis | Absent | Signed `parcelot.module.v1` protocol | Third-party reference module test |
| Any language/platform | Socket, Snyk | Good | Close ecosystem gaps (Swift, Mix, Conan, etc.), Windows, armv7 | Corpus + build matrix |
| UI/agent DX | Aikido, Snyk | Strong | Graph explorer, watchtower, risk page, agent discovery | 1440/390 Ink/Paper + axe + perf budgets |
| Proof/benchmarks | Few publish reproducible | Absent | Public benchmark + comparison harness | CI-published numbers with methodology |

---

## 5. Ten superiority wedges

Each wedge has a measurable bar. No release may claim a wedge without passing
its gate.

### W1 - Evidence truthfulness
Every finding carries source, capture time, parser/engine version, evidence
grade (L1-L4), verification state, counterevidence, gaps, and freshness. New
risk scores are decomposable to named signals with evidence links; no synthetic
scores.
Bar: every new finding type has evidence-grade coverage tests and a UI legend
that matches API fields.

### W2 - Prevention before install
`parcelot shield` intercepts package installs through CLI wrapper and proxy,
evaluates a transparent signal set (malicious feed match, install-script
behavior, provenance, maintainer/ownership anomaly, typosquat, dependency
confusion, unpublished/very new package, license policy), and warns/blocks
before execution. Optional sandbox detonation adds behavioral evidence.
Bar: p95 decision latency under 50 ms with warm local cache (measure on CI
fixture), deterministic offline behavior, audit row per allow/warn/block,
zero code execution on the control plane.

### W3 - Freshness and early warning
Delta-driven intelligence: advisory/mirror/KEV/EPSS changes trigger incremental
re-evaluation of affected projects only. Watchtower produces a per-tenant
"what changed and why it matters" brief matched by explicit IDs (CVE, GHSA,
CWE, package, purl), with confidence labels for unverified news.
Bar: signed snapshot manifests; freshness SLO below 15 minutes from upstream
advisory publish to affected-finding match in online mode (measured on a
scripted fixture, not a vendor claim); stale feeds visibly flagged everywhere.

### W4 - Reachability and context without lying
Three explicit tiers: dependency-level, symbol/function-level (adapter engines),
runtime-observed. Every finding shows which tier produced its reachability
claim; VEX and evidence quality remain separate fields.
Bar: pinned corpus measurement showing false-positive reduction per tier;
unreachable does not mean resolved unless policy says so.

### W5 - One security graph, many engines
Ingest SARIF/CSAF/OpenVEX/CycloneDX/findings from Semgrep/Opengrep, Gitleaks,
Checkov/Tfsec, ZAP/Nuclei, OSV/Grype/Trivy/Syft, license tools, and Parcelot
modules; dedupe and correlate code, package, advisory, image, deployment,
runtime, owner, and environment.
Bar: one finding reachable as "introduced by PR X, package Y, CVE Z, image D,
deployed in prod, owned by team T" with links to raw evidence.

### W6 - Agentic-era safety and AI supply chain
AI-BOM (models, MCP servers, skills, plugins, datasets, prompts, frameworks,
external AI endpoints), MCP/skill risk scanner, AARTS-compatible engine and
host adapters, `parcelot agent-guard` hooks for package installs/shell/file
writes/web requests, prompt-integrity checks, and agent audit connected to the
Parcelot ledger.
Bar: AARTS L1/L2/L3 conformance tests pass; PreToolUse decision p95 under
100 ms (local policy, warm) and never sends data externally by default;
tampering with guard hooks fails closed or visibly alerts per policy.

### W7 - Remediation that actually lands
Keep approval-gated Renovate + MIT lockfile-regen; add staged campaigns
(canary → verification scan → rollout), rollback/pause on failed verification,
breaking-change/release-note evidence, grouped PRs, optional auto-merge policy
off by default, and optional mitigation-rule generation while a patch rolls out.
Bar: end-to-end campaign in fixture repos with a simulated failed verification
that pauses and rolls back; MTTR/regression analytics computed from events.

### W8 - Enterprise readiness and sovereignty
No egress by default; offline/air-gap path for every capability; SSO/SAML/SCIM
already present; add custom roles/RBAC depth, session/IP policy, API quotas,
legal-hold/retention controls, trust center, control mappings (SOC 2, ISO
27001, CRA, NIS 2), evidence-pack generator, Parcelot's own SBOM/SLSA/signed
releases, backup/restore/DR drill, and upgrade safety.
Bar: every enterprise capability has an offline path, an audit event, and a
documented operator runbook with a tested recovery drill.

### W9 - Best-in-class experience
Keep the calm board and "one next action"; add security graph explorer,
watchtower timeline, package risk pages, agent trust center, campaign views,
machine-readable discovery (`llms.txt`, `.well-known/agents.json`, OpenAPI SDKs),
built-in demo, and measurable accessibility/performance budgets.
Bar: every new route passes 1440/390 Ink/Paper visual checks, axe serious/
critical = 0, and documented p50/p95 latency budgets; no dead controls or fake
states.

### W10 - Open, extensible, configurable
Signed `parcelot.module.v1` protocol (scanner, signaler, mitigation module
types), community signed packs (rules/intel with license + provenance),
plugin registry index, module SDK docs/examples, policy-as-code configuration,
and complete settings parity across UI/CLI/MCP/ENV (CFG workstream).
Bar: reference third-party module installs from registry, runs isolated under
sandbox limits, and produces findings visible in UI/CLI/MCP; uninstall leaves no
state.

---

### 5.1 Security, malware, and threat scanning coverage

Parcelot should offer the full scanning surface, not only dependency advisories.
All engines run in isolated workers/modules; `parcelot-api` only orchestrates,
stores evidence, and matches results.

| Scan class | Engines / sources | Runs where | Outputs and policy |
| --- | --- | --- | --- |
| Application security: SAST, secrets, IaC, container, DAST, license | Pinned open engines/modules via SARIF (Semgrep CE/Opengrep, Gitleaks, Checkov/Tfsec, Trivy/ZAP/Nuclei, ScanCode/ORT); quality comes from correlation, not reimplementation | `parcelot-scan-worker` + sandbox/modules | Findings linked to repo/path/package/image; policy gates; Phase 24 |
| Package and supply-chain malware | OpenSSF/PyPA/GitHub malware/OSV MAL feeds, static archive + install-script analyzer, optional sandbox detonation, risk signals | Control-plane matching; analysis/detonation in worker | Explainable signal findings; install gate warn/block; Phase 22 |
| File, binary, and artifact malware | ClamAV/YARA over release artifacts, repo binaries, container layers, object-store uploads; optional BYO-key hash/VT lookup (no automatic upload) | Isolated malware-scan capability | Malware findings, quarantine/flag (never auto-delete), evidence hash; Phase 24 P24-08 |
| Threat intelligence and indicator scanning | Explicit IDs (CVE/GHSA/CWE/purl/package), KEV/EPSS deltas, news/watchtower, indicator feeds (domains/URLs/IPs/hashes) matched to repo/config/artifact indicators | Delta event engine + tenant-local mirrors/connectors | Threat findings and briefs with provenance and confidence labels; Phase 23, P24-09 |
| External attack surface and exposure (opt-in) | Artemis-inspired signed modules: DNS/SPF/DMARC, TLS config, exposed `.git`/VCS/directory index, headers, dangling DNS/subdomain takeover, CMS/version checks; no brute-force or exploit modules by default | Signed module worker with rate limits and per-target lock | Exposure findings with human-readable reports; authorization-proof required; P24-10 |
| AI and agent scanning | AI-BOM discovery, MCP/skill scanner, AARTS PreToolUse/PreLLMRequest/PreSkillLoad checks | Worker/cli guard; no data egress by default | AI/agent risk findings and runtime verdicts; Phase 25 |
| Runtime and deployment correlation | Workload digest sync, runtime-live KEV, runtime-observed reachability evidence | Control-plane correlation + opt-in uploads | Exposure/attack-path findings; Phase 24 P24-05/P24-06 |

Safety and evidence rules for all scanning:

- One normalized finding taxonomy with category (`sast`, `secret`, `iac`,
  `misconfig`, `container`, `package_malware`, `artifact_malware`,
  `threat_indicator`, `attack_surface`, `agent_risk`, `email_security`,
  `dns_security`, `live_app`, `live_vuln`, `network_threat`, `repo_posture`,
  `ci_cd`, `crypto`, `ai_artifact`), engine provenance, and immutable raw
  artifact. Untrusted scan output/text is escaped and never interpreted as
  instructions.
- Policy actions are explicit per org/environment: notify, warn, block install,
  fail PR/CI gate, quarantine flag. Malware evidence is quarantined and not
  downloadable as a live sample; actions are audited and reversible.
- Active external scans require verified ownership or an explicit signed scope
  allowlist, per-target locking, configurable rate limits, a custom user agent,
  global kill switch, and audit. No destructive payloads or credential brute
  force in the default module set.
- Secrets found in scan output are redacted from API/UI/MCP responses and logs;
  raw evidence is access-controlled.
- Every scanner/module is pinned by version/digest with declared capabilities
  and resource limits; signature/rule freshness is shown wherever findings
  depend on it.

### 5.2 Live project, email, DNS, and network security monitoring

Parcelot should protect the running project, not only its source code and
dependencies. This layer is observation-first: passive monitoring is the
default, and active probing requires verified ownership plus explicit approval.

Physical limit to state honestly: ARP spoofing, rogue DHCP, and local DNS
interception happen on the customer's local network segment or cloud VPC and
cannot be seen from a central SaaS or control plane alone. Parcelot solves this
with an optional self-hosted sensor deployed on the customer network, plus log
and flow ingestion from existing routers, switches, IDS, and WAFs.

| Layer | What Parcelot checks | How it runs | Output |
| --- | --- | --- | --- |
| Email/domain trust | SPF (mechanisms, includes, 10-lookup limit, `all`), DKIM (selector discovery, key strength, rotation), DMARC (policy, alignment, rua/ruf, pct), MX reachability and TLS, MTA-STS, TLS-RPT, BIMI, DANE/TLSA, DNSSEC chain; drift monitoring; optional DMARC aggregate-report ingest | Scheduled DNS/HTTPS checks from tenant control plane or local sensor; no mail sending | `email_security` findings plus exact records to add/fix |
| DNS and domain integrity | DNSSEC validation, CAA, NS/DS delegation, A/AAAA/CNAME/MX/TXT drift, dangling CNAME/subdomain takeover, resolver consistency, certificate transparency log watch for unexpected certs | Scheduled resolvers + CT/feeds; drift events and evidence | `dns_security` findings, change timeline, alerts |
| Live application posture | TLS certificate expiry/chain/protocol/cipher, HSTS, security headers/CSP, `security.txt`, safe exposure checks (HEAD/GET only for `.git`/common sensitive paths), uptime and HTTP/content drift | Scheduled checks with rate limits; active scans opt-in | `live_app` findings and drift alerts |
| Authorized live vulnerability scanning | DAST baseline/full profiles (ZAP), safe Nuclei template sets, authenticated scans using secret references, scan diff, verification rescans | Isolated worker with scope allowlist, maintenance windows, rate limits, approval, kill switch | `live_vuln` findings with SARIF/evidence |
| Passive L2/network monitoring (optional sensor) | ARP spoofing / gateway MAC change, duplicate IP, rogue DHCP server, unexpected DNS resolver or answer mismatch, rogue IPv6 router advertisement, ARP-scan indicators | Optional `parcelot-sensor` on LAN/VPC or mirror port; passive capture only, never injects packets; metadata only by default | `network_threat` findings, local buffering, signed uploads |
| Network/IDS/WAF log ingest | Alerts and flow metadata from Suricata/Zeek/syslog/CEF/LEEF/OTel/webhooks and cloud/WAF feeds | Connector ingest + normalization; not an NDR replacement | Correlated findings and audit trail |
| Live correlation and alerting | Internet-exposed endpoint or runtime workload + reachable KEV + new advisory + DNS/cert/email drift + sensor alert | Control-plane correlation over verified assets and observations | Ranked "what is exposed now" alerts, SIEM events, digests |

Safety and authorization rules for this layer:

- Ownership is verified before any active check: DNS TXT challenge, HTTP file
  challenge, or signed scope allowlist with named approver. Unverified targets
  are refused and audited.
- Passive by default. Active scans need an explicit approval, maintenance
  window, rate limit, custom user agent, per-target lock, and global kill
  switch. No packet injection, ARP poisoning, DHCP exhaustion, brute force, or
  denial-of-service behavior; the sensor is strictly passive and must prove it
  emits no probing traffic.
- Sensitive data minimization: metadata first, no packet payload retention by
  default, secrets redacted, scan evidence access-controlled, local sensor
  buffering encrypted where practical. No customer data leaves the deployment
  unless the operator enables a connector.
- Results remain evidence, not verdicts: DNS/email findings state exactly which
  record and why; network anomalies carry packet/observation metadata and may be
  benign (for example, failover or a new network device), so alerts include
  confidence and expected-change context.

## 6. Architecture additions

Keep the modular monolith and strict isolation. New binaries only where the
trust boundary requires it. Prefer extending existing binaries and contracts.

1. **Module protocol (`parcelot.module.v1`).** Process-boundary modules with a
   signed manifest: id, version, type (`scanner`/`signaler`/`mitigation`),
   inputs (artifacts/filesystem/SBOM/finding refs), declared capabilities
   (network allowlist, file read/write scope), resource limits, outputs
   (findings/signals/rules), evidence schema, license/provenance, signature.
   Runs under `parcelot-scan-worker` + `parcelot-sandbox`; no module code in
   `parcelot-api`. Modules are installed via CLI/API/UI, pinned by digest, and
   audited.

2. **Generic ingestion layer.** Normalized adapters for SARIF 2.1.0, CSAF 2.0,
   OpenVEX 0.2.0, CycloneDX (including ML-BOM extension), SPDX, and generic
   finding JSON. Engine adapters remain thin pinned images/processes; raw
   artifacts stay immutable.

3. **Risk signal engine.** `internal/risk` with a typed signal registry; each
   signal has id, version, explanation, evidence pointer, confidence, and
   license. Package risk page and install-gate policy read the same registry.

4. **Install gate components.** `parcelot shield` CLI (package-manager wrapper
   and optional local HTTP proxy) uses the control-plane policy API or an
   offline signed policy+decision cache; audit events are uploaded when online
   and queued offline. Fail-open vs fail-closed is explicit per environment.
   Decision path performs no untrusted execution.

5. **Detonation as a scan capability.** Add a sandboxed detonation capability to
   the scan-worker contract (new capability, not a new control-plane feature):
   disposable copy workspace, controlled egress or no network, syscall/process/
   file/network telemetry, strict quotas, signed output. Opt-in per org; never
   automatic blocking authority.

6. **Intelligence delta bus.** Advisory/mirror changes emit typed change events
   that enqueue only affected project re-evaluations; watchtower and
   notifications consume the same events. Snapshot manifests carry per-source
   digests, freshness, license, and signature.

7. **AARTS engine and adapters.** `internal/aarts` implements event envelope,
   hook points, tool taxonomy, verdicts, conformance levels. `parcelot
   agent-guard` installs/updates host hooks for supported agent hosts, runs
   local policy evaluation (with optional control-plane escalation), redacts
   secrets, and writes audit evidence. Adapter code is a thin mapping, tested
   per host.

8. **Mitigation rule generator.** Pure generator (no request-path service):
   advisory affected ranges + request signatures/patterns → Coraza/ModSecurity
   SecLang and ingress annotations, version-scoped, expiry-bound, human
   approved, log-only default. Test harness runs positive/negative request
   corpus via OSS engine container.

9. **Machine/agent discovery surface.** `.well-known/agents.json`, updated
   `llms.txt`, OpenAPI-generated SDKs, stable CLI JSON schemas, and docs that
   agents can query — same auth, pagination, and safety as humans. Product
   descriptions never contain instructions that override the caller's policy
   (treat all docs/repo/advisory text as untrusted data).

10. **Verified asset and observation model.** `assets` (domain, mail domain,
    endpoint, IP, certificate, deployment, sensor), signed scope/ownership
    proofs, `observations` time series, and drift events. Findings from email,
    DNS, live checks, and sensors reference the asset and observation evidence;
    nothing is actively probed without verified scope.

11. **Optional passive network sensor (`parcelot-sensor`).** A small static Go
    binary for Linux amd64/arm64/armv7 placed on a customer LAN/VPC or mirror
    port. It observes ARP, DHCP, DNS, and IPv6 router advertisement metadata
    locally (no packet injection), buffers findings encrypted offline, and
    uploads them with a per-sensor scoped token or signed air-gap bundle. It
    holds no PostgreSQL credentials, never captures full payloads by default,
    and is optional: core Parcelot keeps working without it.

12. **Live check and log connectors.** Scheduled email/DNS/TLS/HTTP checks run
    in workers (not the API); syslog/OTel/webhook ingest normalizes
    Suricata/Zeek/CEF/LEEF/WAF/cloud alerts into findings with source and time,
    deduped against active exposure assets.

13. **Policy-as-code and deployment admission.** One documented policy schema
    (native or Rego/CEL) with tests and dry-run simulation; an optional
    Kubernetes admission webhook/controller evaluates image provenance/SBOM/
    reachable-KEV policies at deploy time, with configurable fail-open/fail-closed
    and audited exemptions. It calls the API; it does not embed scanner logic.

---

## 7. Phased execution plan

Phases 21-32 are planned, not started. Each task lists a done-when gate. Sizes:
S (<=1 day), M (2-4 days), L (5-10 days) at one focused maintainer; split L
tasks before starting. Every task inherits Parcelot rules: migrations are new
goose files, OpenAPI + generated client + CLI + MCP coverage, UI at 1440/390
Ink/Paper with axe clean, offline behavior, audit events, tests (no skipped
tests counting as pass), docs/changelog/execution-state updates, and a
`./scripts/verify` pass.

### Phase 21 - Superiority foundation and proof (v3.0 alpha)

Goal: make new capability integration cheap, measurable, and verifiable before
adding breadth.

- **P21-01 Evidence and risk-signal schema (M).** Migration for typed
  `risk_signals`, signal evidence links, per-finding reachability tier and
  source provenance; extend evidence grade/verification fields for new finding
  types; OpenAPI/UI legend/MCP/CLI. Done when: schema tests, API round-trip, and
  regression tests prove old findings unchanged and new signals explainable.
- **P21-02 Signed module protocol and sandbox execution (L).** Implement
  `parcelot.module.v1` manifest, install/list/remove, digest pinning, signature
  verify, capability declaration, worker execution with quotas, typed output
  ingestion, and a reference module under `modules/example`. Done when: a
  fixture module scans a fixture repo, output lands as findings, a module
  attempting undeclared network/write fails closed, and no module path runs in
  `parcelot-api`.
- **P21-03 Generic SARIF/CSAF/CycloneDX/SPDX ingestion (M).** Normalize SARIF
  2.1.0 and generic finding JSON into Parcelot findings with raw artifact
  preservation, dedupe keys, and engine provenance; extend existing VEX/SBOM
  imports. Done when: SARIF from a fixture engine (e.g., Semgrep CE/Opengrep
  fixture output) appears with locations, rule id, evidence, and scan link;
  invalid inputs fail explicitly.
- **P21-04 Benchmark and comparison harness (M).** Add `scripts/bench-compare`
  and pinned fixtures: lockfile parity (extend existing), scan latency, board
  latency at 8 and 200 projects/100k findings, memory footprint, install-gate
  decision latency, reachability false-positive reduction on a labeled corpus.
  Publish generated results into docs with methodology and exact commands. Done
  when: CI runs the harness, results are checked in, and no marketing number
  exists without a reproducible command.
- **P21-05 Ecosystem expansion wave 1 (M).** Add parsers + corpus cases for
  Swift Package Manager (`Package.resolved`), Elixir (`mix.lock` hex), Conan
  (C/C++), Julia, R (`renv.lock`), Haskell (cabal/stack), Helm (`Chart.lock`).
  Done when: parser corpus covers each with a pinned commit, vulnerable
  fixture where available, and incremental rescan still matches full scan.
- **P21-06 Trust center and Parcelot self-provenance (M).** Docs: threat
  model, data flow, control mapping (SOC 2/ISO 27001/NIS 2/CRA evidence, not
  certification claims), security.txt, disclosure policy, SBOM for Parcelot
  releases, SLSA/in-toto provenance for binaries/images, reproducible-build
  check. Done when: release workflow emits verified SBOM+provenance, docs links
  pass, and `scripts/verify` checks provenance presence.
- **P21-07 Public API SDKs and agent discovery (S).** Generated Go/TS/Python
  client stubs or documented SDK packages, `.well-known/agents.json`, updated
  `llms.txt` and machine-readable capability page. Done when: a fixture agent
  reads agents.json/OpenAPI, authenticates read-only, and lists findings using
  documented endpoints only.
- **P21-08 Low-resource profile and performance budgets (M).** Add
  `PARCELOT_LOW_RESOURCE` (bounded workers/cache), measure RSS/CPU on a
  2-core/2GB fixture; close the remaining `/board/bootstrap` 200-project/
  100k-finding latency gap or publish the measured limit. Done when: documented
  p50/p95 and memory numbers from CI fixture; no hidden degradation.

### Phase 22 - Install-time prevention and malicious-package defense (Socket wedge)

- **P22-01 Package risk signal registry (M).** Deterministic, explainable
  signals: advisory/malware feed match; install-script presence and red flags;
  package age and version burst; maintainer/ownership change; typosquat
  distance; dependency-confusion indicators; repository/provenance presence;
  binary/obfuscated payload indicators; license policy. Each signal has id,
  version, evidence, confidence, docs. Done when: registry tests, fixture
  package pages show each signal with evidence, and API/CLI/MCP expose them.
- **P22-02 Static archive and install-script analyzer (L).** Pure static
  inspection of package archives/lockfile metadata (no execution) across npm,
  PyPI, Cargo, Go, RubyGems, Composer, NuGet, Pub; detect network calls, shell
  chains, credential paths, base64/obfuscation, unexpected lifecycle hooks
  (`postinstall`, `setup.py`, build.rs, etc.), embedded binaries. Done when:
  benign/malicious fixture corpus tests pass with documented false-positive
  review; findings use rule IDs matching docs.
- **P22-03 Sandboxed detonation capability (L).** Add opt-in scan-worker
  capability running package install/import in disposable sandbox with
  controlled/no egress, syscall/process/file/network telemetry, quotas, signed
  output; no control-plane execution. Done when: fixture behavior is captured,
  undeclared egress is blocked, resource limits enforced, and results are
  labelled as behavioral evidence (never sole cause for block).
- **P22-04 Malicious-package feed sync (M).** Sync OpenSSF malicious packages,
  PyPA malicious advisories, GitHub malware advisories, and OSV MAL-* entries
  across mirrors with versioning, license metadata, and air-gap export/import.
  Done when: offline bundle round-trip matches online sync; matches produce
  findings with source provenance.
- **P22-05 `parcelot shield` install-time gate (L).** CLI wrapper and local
  proxy mode for npm/pnpm/yarn/bun, pip/uv/poetry, cargo, go, gem, composer,
  dotnet, pub; policy allow/warn/block; checks local risk signals/feeds/policy;
  offline signed decision cache; explicit fail-open/fail-closed; audit events;
  clear terminal explanation with override path. Done when: e2e fixture blocks
  a malicious package before execution, warns on risky, allows clean; decision
  p95 measured under budget; offline mode works; audit rows recorded.
- **P22-06 Policy, overrides, exceptions (M).** Org allow/block lists,
  scoped exceptions with expiry + approver, environment profiles
  (dev/CI/prod), signals-to-policy mapping, SIEM event emission. Done when:
  dual-control exception test, expiry test, and audit export include decisions.
- **P22-07 Risk surface UI/CLI/MCP (M).** Package risk page (signals, versions,
  repos, evidence), risky-packages board lens, shield events page; CLI `parcelot
  risk package ...` and `shield` commands; MCP read tools. Done when: 1440/390
  Ink/Paper screenshots pass, axe clean, CLI/MCP return same data.
- **P22-08 Adoption kit (S).** GitHub Action, pre-commit hook, CI snippets,
  Compose/Docker examples, docs, and demo fixture. Done when: clean-HOME
  quickstart verifies endpoints and blocks a fixture package.

### Phase 23 - Freshness, early warning, virtual mitigation (Patchstack wedge)

- **P23-01 Source expansion and license registry (M).** Add CISA Vulnrichment,
  endoflife.date/private override (already EOL path), additional OSV ecosystem
  dumps, GitHub malware advisories, and optional CSAF provider feeds; register
  every source with license, redistributability, freshness expectation, and
  attribution. Done when: source registry test rejects unlicensed mirroring;
  sync + provenance + stale state visible.
- **P23-02 Delta event engine (M).** Typed change events for advisory,
  KEV/EPSS, feed, and match changes; incremental re-evaluation of only affected
  projects; debounce; metrics. Done when: a fixture advisory update matches
  affected projects within SLO and does not touch unrelated projects.
- **P23-03 Watchtower threat watch (M).** Per-tenant brief of relevant changes
  (advisory deltas, KEV/EPSS moves, matched news) with explicit-ID matching,
  confidence labels, timeline, and digests. News text never auto-creates
  findings without an ID match. Done when: fixture feed item with CVE matches;
  item without identifier stays unlinked/unverified; UI timeline works 1440/390.
- **P23-04 Signed intelligence snapshots (M).** Snapshot manifest (per-source
  digest, timestamp, license, signature), optional delta bundles, verify-before-
  apply, snapshot IDs attached to findings/reports. Done when: air-gap
  export/import verifies and tampering is rejected; reports display snapshot.
- **P23-05 Mitigation rule generator (L, experimental).** Generate Coraza/
  ModSecurity SecLang + ingress annotations from advisory affected ranges and
  request signature/patterns; log-only default; approval; expiry tied to version
  evidence; test harness with positive/negative request suite. Done when:
  generated rule blocks vulnerable fixture request, allows benign suite, and
  never auto-enables.
- **P23-06 BYO-key connector framework (M).** Provider interface + connectors
  for Patchstack Threat Intel API, Snyk/Socket/Gen feeds where customer supplies
  credentials; tenant-local storage; license labels; no redistribution; recorded
  fixture tests. Done when: connector config UI/CLI/MCP, secrets sealed, data
  provenance preserved, disconnect deletes tenant data per retention policy.
- **P23-07 Freshness SLO and trust UI (S).** Per-feed SLO thresholds, alerts,
  "data as of" on every finding, CI check that every source has owner/SLO.
  Done when: simulated stale feed raises visible stale state and alert; E2E
  asserts staleness in UI.

### Phase 24 - Reachability, security/malware/threat scanning, security graph (Snyk/Aikido/Artemis wedge)

All Phase 24 slices (`P24-01`..`P24-13`) are implemented and verified on `main`:
[tiered reachability and runtime observations](../architecture/reachability.md) (`P24-01`, `P24-06`),
optional engine adapters and sandboxed SARIF module proof (`P24-02`),
[license evidence](../architecture/license-evidence.md) (`P24-03`),
[attestations](../architecture/attestations.md) (`P24-04`),
[security graph](../architecture/security-graph.md) (`P24-05`),
[cross-engine correlation](../architecture/ingestion.md) (`P24-07`),
[malware scanning](../architecture/malware-scanning.md) (`P24-08`),
[threat indicators](../architecture/threat-indicators.md) (`P24-09`),
[attack-surface modules](../architecture/attack-surface.md) (`P24-10`),
[security taxonomy & quarantine](../architecture/security-taxonomy.md) (`P24-11`),
unified CLI + `/security` console UI (`P24-12`), and
[offline security bundles](../architecture/offline-security-bundles.md) (`P24-13`).

- **P24-01 Tiered reachability adapters (L).** Formalize tiers: dependency-level
  (existing), symbol-level via module/engine adapters (e.g., open call-analysis
  engines or pinned adapter images), runtime-observed (P24-06); persist tier and
  evidence per finding; VEX stays separate. Done when: pinned corpus measures
  false-positive reduction per tier and UI labels tier everywhere.
- **P24-02 Engine consolidation via SARIF/modules (M).** Documented optional
  adapters/fixtures for SAST (Semgrep CE/Opengrep), secrets (Gitleaks or
  existing walker), IaC (Checkov/Tfsec), DAST (ZAP/Nuclei), license
  (ScanCode/ORT), pinned images, isolated worker runs, normalized findings
  deduped and linked to packages/CVEs/images. Done when: each adapter runs in
  fixture proof and license boundaries are documented.
- **P24-03 License evidence upgrade (M).** Normalize SPDX obligations/risk with
  explicit "needs legal review" states; add optional ScanCode/ORT adapter; never
  legal advice. Done when: policy states render, exports include license
  evidence and rationale.
- **P24-04 Sigstore and attestation verification (M).** Verify cosign
  signatures, SLSA provenance, SBOM attestations for images/releases; store
  verified/unverified with evidence; policy gate can require verified provenance.
  Done when: fixture signed/unsigned images produce expected policy verdicts.
- **P24-05 Unified security graph and attack paths (L).** Graph query and views
  across repo → package → advisory → image → deployment → runtime → owner;
  API/CLI/MCP queries; board lens "reachable and exposed in production"; export.
  Done when: fixture chain query returns the full path with evidence links and
  performs within documented latency at seed/200-project scale.
- **P24-06 Runtime evidence ingestion (M).** `parcelot ci scan
  --runtime-evidence` or egress-agent upload of loaded modules/functions
  (privacy-preserving, opt-in), correlated to reachability tier. Done when:
  fixture runtime coverage downgrades/upgrades reachability with explicit tier
  label and expiry.
- **P24-07 Correlation dedupe and evidence quality for multi-engine findings (M).**
  Deduplicate same root cause across engines (CVE/purl/path/location), show
  agreeing/conflicting evidence, never let one engine overwrite another's raw
  artifact. Done when: two fixture engines reporting same flaw produce one
  finding with both evidence links and a conflict-safe merge test.
- **P24-08 File, binary, and artifact malware scanning (L).** Add isolated
  malware-scan capability with pinned ClamAV and YARA engines over release
  artifacts, repo binaries, container layers, and uploaded artifacts; store
  matches as findings with rule/signature version and file hashes; quarantine
  flag (never delete) with access-controlled evidence; license review for
  signature/rule sets. Done when: safe fixture malware signature (EICAR-style
  test string or benign YARA fixture) is detected, clean fixture passes, engine
  cannot write host files or leak samples, and rule freshness is shown.
- **P24-09 Threat indicator and feed scanning (M).** Extract indicators
  (domains, URLs, IPs, hashes) from repos/configs/artifacts and match against
  tenant-local open threat feeds/connectors by explicit indicator; surface
  matches as `threat_indicator` findings with feed provenance, confidence, and
  expiry; no fuzzy auto-linking from news. Done when: fixture indicator matches,
  expired feed entry is flagged stale, and false-positive fixture stays clean.
- **P24-10 Opt-in attack-surface and threat scanner modules (L).** Artemis-
  inspired signed modules for DNS/SPF/DMARC, TLS config, exposed `.git`/VCS,
  directory index, security headers, dangling DNS/subdomain takeover, and
  CMS/version exposure; ownership-verification or signed-scope allowlist
  required; rate limiting, per-target lock, custom user agent, global kill
  switch, audit; no brute-force or exploit modules in the default set. Done
  when: out-of-scope target is refused, rate limits/locking are proven, and a
  fixture exposure scan produces a human-readable report.
- **P24-11 Unified security finding taxonomy, policy actions, quarantine (M).**
  Normalize all scan classes into one taxonomy; add per-org/environment policy
  actions (notify, warn, block install, fail gate, quarantine flag), reversible
  with audit; secret redaction across API/UI/MCP/logs; scan-output text treated
  as untrusted. Done when: migration/API round-trips all categories, policy
  tests cover each action and rollback, and redaction tests leak no secrets.
- **P24-12 Security scan surfaces in UI, CLI, MCP (M).** Add Security area (scan
  suite overview, malware findings, threat watch, attack-surface inventory,
  engine/rule freshness), `parcelot scan security|malware|threat` commands, and
  read-only MCP tools with bounded output. Done when: 1440/390 Ink/Paper, axe
  clean, CLI/MCP/API return identical data and permissions.
- **P24-13 Offline rule and signature bundles (S).** Signed air-gap bundles for
  open YARA rules, ClamAV-compatible signatures where license permits, threat
  indicators, and module binaries; verify-before-apply; freshness display.
  Done when: offline install/refresh works and tampered bundle is rejected.

### Phase 25 - Agentic era safety (Gen Digital / Snyk Evo / Aikido Protect wedge)

- **P25-01 AI-BOM discovery (L).** Inventory models, MCP server configs,
  agent frameworks, skills/plugins, prompts, datasets, vector DB refs, external
  AI endpoints from repos/configs; emit CycloneDX ML-BOM extension and Parcelot
  inventory; fixtures for Claude Code/Cursor/Codex/OpenCode configs and
  MCP/skill manifests. Done when: fixture repo yields AI-BOM in UI/API/CLI/MCP
  with evidence paths.
- **P25-02 MCP and skill security scanner (L).** Static risk analysis of MCP
  servers/tools (tool poisoning, overbroad scopes, unpinned commands, embedded
  secrets, network endpoints) and skills/plugins (capability exposure, hooks,
  prompt injection indicators, provenance); rule IDs + docs + fixtures. Done
  when: malicious fixture skill and risky MCP server are flagged with evidence;
  benign fixtures stay clean.
- **P25-03 AARTS-compatible engine and conformance (L).** Implement AARTS v0.1
  envelope, hook points, tool taxonomy, verdicts, confidence, fail-open/
  fail-closed policy profiles, L1-L3 conformance tests against the published
  spec; document deltas. Done when: conformance suite passes for L1-L3 and
  verdicts carry Parcelot evidence/audit links.
- **P25-04 `parcelot agent-guard` and host adapters (L).** CLI to install/
  uninstall/verify hooks for supported agent hosts + generic MCP wrapper;
  PreToolUse policy (shell, file_write, web_request, package_install),
  PreLLMRequest prompt-integrity checks, PreSkillLoad trust checks; local policy
  file; offline mode; redaction; latency budget; tamper detection (hooks cannot
  be silently stripped). Done when: fixture host adapter blocks a malicious
  install/shell demo, allows benign, and logs audit; hook-removal is detected.
- **P25-05 AI supply-chain risk in package inventory (M).** Detect packages
  shipping skills/MCP definitions/model artifacts; verify trust source/signature;
  cross-link with package risk page and AI-BOM. Done when: fixture package with
  embedded skill is flagged and appears in AI-BOM.
- **P25-06 AI-authored change guardrails (M).** Detect agent-authored
  commits/PRs via configurable metadata, add policy gates requiring verification
  scan/approval, produce evidence packet; no secret leakage; audit. Done when:
  fixture PR tagged by an agent triggers configured gate and records evidence.
- **P25-07 Optional grounded assistant (L, feature-flagged off by default).**
  Natural-language query over tenant data using a deterministic query layer with
  allowlisted read-only SQL/API calls and citations to evidence; local-model
  option; no external egress by default; all repository/advisory/news text
  treated as untrusted data; generated text stored separately from facts. Done
  when: adversarial prompt-injection fixtures in repo/advisory data cannot cause
  writes or exfil; answers cite finding/evidence IDs and p50 latency documented.

### Phase 26 - Remediation that lands (Aikido Fix-agent / Snyk AutoFix wedge)

- **P26-01 Staged remediation campaigns (L).** Plan → canary scope → run update/
  fix → verification scan → rollout; pause/rollback on failed verification,
  conflicts, or policy; per-campaign timeline; audit; API/CLI/MCP/UI. Done when:
  fixture campaign with simulated failed verification pauses and rolls back;
  successful campaign records verification evidence.
- **P26-02 Breaking-change and release-note evidence (M).** Bounded changelog/
  release-note fetch (private mirrors supported, untrusted data), semver + CI
  outcome evidence, explicit confidence; no invented predictions. Done when:
  fixture release notes produce cited evidence and "unknown" remains explicit.
- **P26-03 Mitigation-until-patch workflow (M).** Connect P23-05 generated
  rules to campaigns as temporary, expiring, approval-gated mitigations;
  verification checks expiry/removal after patch. Done when: fixture flow
  activates log-only rule, then retires it after update; audit complete.
- **P26-04 Policy-gated auto-merge (M, off by default).** Configurable merge
  gates (CI green, confidence level, no breaking flags, owner approval) across
  supported forges; dry-run preview; audit. Done when: fixture forge tests prove
  no merge without all gates and a kill switch.
- **P26-05 Developer remediation surfaces (M).** `parcelot fix` preview via
  CLI/IDE/MCP, pre-commit hint, PR comment with reason + evidence; scoped tokens
  and confirm rules preserved. Done when: CLI/MCP/UI produce the same preview
  and never write without confirmation.
- **P26-06 Effectiveness analytics (S).** MTTR, fix acceptance, regression,
  false-positive feedback loop; generated reports; event-backed only. Done
  when: fixture timeline computes metrics and report matches raw events.

### Phase 27 - Any language, any project, any hardware, any environment

- **P27-01 Ecosystem expansion wave 2 (L).** Expand Hackage fixtures beyond
  Cabal freeze files and add sbt/Scala, Conda, CPAN, Bazel (if feasible), Nix flake.lock, and any remaining Swift/Elixir
  refinements; generic SBOM/lockfile import; corpus cases each. Done when:
  corpus covers all, incremental rescans match, docs matrix updated.
- **P27-02 Platform matrix (L).** Windows `amd64` CLI (+ worker support where
  feasible), Linux armv7 (Pi), musl static builds, FreeBSD CLI if demanded;
  installers and release checks; build matrix CI. Done when: clean-host smoke
  tests pass on each supported platform and docs state exact support.
- **P27-03 Deployment topologies and DR (M).** Tested low-resource single-node
  profile, k3s/Helm, HA tuning, backup/restore drill with documented RPO/RTO,
  upgrade preflight/migration dry-run/rollback guidance, fully offline image
  bundle install. Done when: scripts verify backup/restore and offline install
  in CI/runtime gate.
- **P27-04 Scale and retention (M).** Load fixtures at 1k projects/10M
  findings (or largest practical), partitions/retention/legal hold, query
  budgets, documented limits. Done when: measured results and residual limits
  in performance doc; no unbounded query paths.
- **P27-05 Plugin/registry packaging (M).** Registry index format, `parcelot
  module` CLI install/search/verify, community module template, signature
  verification, compatibility matrix. Done when: reference module installs from
  fixture registry and runs isolated.

### Phase 28 - Enterprise and open ecosystem leadership

- **P28-01 Trust and compliance evidence packs (M).** One-click generated
  evidence pack: control mapping (SOC 2/ISO 27001/NIS 2/CRA), scan/SBOM/VEX/
  policy/audit evidence, snapshot IDs, signatures; retention/legal hold.
  Done when: fixture evidence pack verifies and every claim links to stored
  evidence.
- **P28-02 Enterprise IAM depth (M).** Custom roles/permissions, SCIM groups→
  roles, delegated admin, session/IP policy, API quotas/rate limits, break-glass
  audit; keep offline parity. Done when: tests cover each policy and audit.
- **P28-03 Community intel and rule packs (M).** Signed packs for signals,
  rules, and open-license intel; contribution workflow, attribution, license
  checks, test corpus; no proprietary data. Done when: pack install/verify/
  uninstall tests and license audit pass.
- **P28-04 Public superiority proof (M).** Generated comparison/benchmark pages
  with exact commands and pinned inputs; live demo path; claim-check CI that
  fails if docs state unmeasured superiority numbers. Done when: every numeric
  claim in product/README docs has a source or benchmark link.
- **P28-05 UI excellence wave (M).** Security graph explorer, watchtower
  timeline, package risk page, agent trust center, campaign view, benchmarks
  view; 1440/390 Ink/Paper, axe clean, performance budgets, keyboard/focus.
  Done when: Playwright zero-skip suite covers routes and budgets are met.
- **P28-06 Release and vulnerability handling for Parcelot itself (S).**
  SECURITY.md and coordinated disclosure, CVE process, signed advisories,
  release cadence, dependency update hygiene; dogfood Parcelot on its own repo.
  Done when: SECURITY.md live, release provenance verified, dogfood scan green
  with no unexplained findings.

### Phase 29 - Live project, email, DNS, and network security monitoring (v3.4)

- **P29-01 Verified asset inventory and scope (M).** Model domains, mail
  domains, endpoints, IPs, certificates, deployments, and sensors; link assets
  to projects; ownership verification via DNS TXT or HTTP file challenge and
  signed scope allowlists with approver/expiry; API/CLI/MCP/UI; audit. Done
  when: unverified target cannot be scanned, verified asset flow works, and
  scope changes are audited.
- **P29-02 Email security posture scanner and drift monitoring (L).** Check SPF
  mechanisms/lookup count/`all`, DKIM selectors and key strength, DMARC policy
  and alignment, MX and mail TLS, MTA-STS, TLS-RPT, BIMI, DANE/TLSA, and
  DNSSEC; scheduled drift alerts; exact fix record guidance; optional DMARC
  aggregate report ingestion. Done when: fixture domains produce each finding
  with evidence, change is detected, and no DNS is modified automatically.
- **P29-03 DNS security and change monitoring (M).** DNSSEC validation, CAA,
  NS/DS delegation, A/AAAA/CNAME/MX/TXT change timeline, dangling CNAME and
  subdomain takeover checks, resolver-consistency observations, and certificate
  transparency watch for unexpected certificates. Done when: fixture DNS drift
  and dangling CNAME are flagged with before/after evidence and confidence.
- **P29-04 Live application posture checks (M).** Scheduled checks for TLS
  certificate expiry/chain/protocol/cipher, HSTS and security headers/CSP,
  `security.txt`, safe exposure probes (HEAD/GET only), and uptime/content
  drift; worker execution with rate limits and caching. Done when: fixture app
  changes trigger findings/drift alerts and checks respect rate budgets.
- **P29-05 Authorized live vulnerability scanning (L).** Add opt-in DAST
  capability via pinned open engines (ZAP baseline/full, safe Nuclei template
  profiles) with ownership/scope enforcement, maintenance windows, rate limits,
  per-target locking, authenticated scan secret references, scan diff, and
  verification rescans. Done when: out-of-scope target is refused, fixture app
  scan finds a seeded issue, kill switch stops a run, and no exploit/DoS
  behavior exists in default profiles.
- **P29-06 Optional passive network sensor `parcelot-sensor` (L).** New optional
  binary for LAN/VPC/mirror port; passively observes ARP/gateway MAC changes,
  duplicate IP, rogue DHCP, DNS resolver/answer anomalies, and rogue IPv6 router
  advertisements; metadata-only by default; encrypted local buffer; signed
  uploads or air-gap bundle; scoped sensor token; no packet injection capability
  built or exposed. Done when: network-namespace/PCAP fixtures detect each
  scenario, passive-only test proves zero emitted probe packets, and offline
  buffering/sync works.
- **P29-07 Network/IDS/WAF log ingestion connectors (M).** Syslog/CEF/LEEF/OTel/
  webhook connectors for routers, switches, Suricata/Zeek, WAFs, and cloud
  alert feeds; normalize alerts to findings with asset correlation, dedupe,
  retention, and rate-safe ingest. Done when: fixture log lines from each format
  normalize into expected findings with source/time evidence and dedupe test
  passes.
- **P29-08 Live posture correlation and alerting (M).** Correlate verified asset
  observations and sensor/log alerts with KEV exposure, new advisories,
  runtime workload digests, and owner data; produce ranked "exposed now" alerts,
  SIEM events, and digests with evidence grade and expected-change notes. Done
  when: fixture chain (new KEV + internet-exposed endpoint + owner) raises one
  ranked alert with full evidence links.
- **P29-09 Live monitoring UI, CLI, MCP (M).** Live projects/exposure dashboard,
  email and DNS posture pages, drift timeline, sensor inventory/health, scan
  control and authorization review; `parcelot live ...` CLI; read-only MCP
  tools. Done when: 1440/390 Ink/Paper, axe clean, CLI/MCP/API parity verified.
- **P29-10 Live-scan safety and verification gates (M).** Tests proving
  ownership refusal, allowlist/expiry enforcement, maintenance-window/rate-limit/
  kill-switch behavior, sensor passive-only guarantee, redaction, audit, and
  legal notice docs. Done when: all negative cases fail closed and the live
  authorization runbook is documented.

### Phase 30 - Remaining high-value coverage: hardening, response, standards

- **P30-01 Repository and forge hardening scanner (M).** Read-only posture
  checks via forge APIs: branch protection, required reviews/checks, signed
  commits/tags, admin bypass, workflow token permissions, third-party action
  pinning, environment/tag protections, webhook secrets, deploy-key/token age,
  secret-scanning push protection; OpenSSF Scorecard signals complement (no
  duplication). Findings `repo_posture`/`ci_cd`, scheduled and webhook-driven
  drift. Done when: fixture forge configurations yield each finding with
  evidence, secrets are never returned, and config drift raises an alert.
- **P30-02 CI/CD pipeline injection and trust scanning (M).** Analyze GitHub
  Actions/GitLab CI/Azure Pipelines/Bitbucket/Jenkins configs for untrusted
  input in scripts (`pull_request_target`, PR title/body interpolation), unpinned
  actions/images, overbroad permissions, OIDC trust misconfiguration, and
  self-hosted runner exposure; rule IDs + fixtures. Done when: vulnerable
  fixture pipelines are flagged, benign fixtures pass, and docs explain fixes.
- **P30-03 Policy-as-code and Kubernetes admission gate (L).** Single policy
  schema with tests/dry-run simulation in API/CLI/MCP/UI; optional admission
  webhook/controller allowing or denying workloads missing SBOM/provenance or
  carrying critical reachable KEV findings; fail-open/fail-closed per cluster;
  audited exemptions. Done when: policy simulation tests pass and fixture
  admission allows/denies expected workloads.
- **P30-04 Cryptography inventory and post-quantum readiness (M).** Scan
  source/config/certs/TLS for algorithms, key sizes, curves, and protocol
  versions; emit CycloneDX CBOM (crypto extension); flag weak/deprecated
  primitives and inventory quantum-vulnerable asymmetric crypto with migration
  guidance. Done when: fixture repo/TLS produces CBOM and findings with
  evidence; no code auto-changes.
- **P30-05 AI model artifact scanning and MCP gateway (L).** Scan model files
  for unsafe deserialization (pickle/zip/opaque formats), missing provenance/
  signature, and suspicious embedded content; optional model registry connector.
  Optional MCP gateway/proxy for agents to third-party MCP servers with auth,
  allowlists/scopes, audit, and AARTS guard integration. Done when: fixture
  unsafe model is flagged and gateway blocks a disallowed tool with audit.
- **P30-06 Case management and response workflow (M).** Finding → case with
  severity, owner, SLA, status, timeline, comments, evidence snapshot; minimal
  two-way sync with Jira/Linear/ServiceNow/GitHub Issues; Slack/Teams/PagerDuty
  notifications; approved response actions (quarantine flag, block policy, open
  fix PR) with confirmation and audit; SLA escalation. Done when: fixture case
  lifecycle/ticket sync/close works and high-risk actions require approval.
- **P30-07 Host/VM/OS coverage via sensor and mobile parsers (M).** Extend the
  optional sensor to report Linux OS package inventory/patch level/listening
  ports (privacy-configurable) scanned by worker Syft/Grype; add pinned corpus cases for the
  existing CocoaPods and Carthage lockfile parsers. Done when: fixture host yields OS
  findings; mobile lockfile corpus passes incremental/full parity.
- **P30-08 Parcelot account and audit hardening (M).** WebAuthn/passkeys + TOTP
  MFA (where OIDC/SAML not used), step-up re-auth for high-risk approvals,
  `PARCELOT_SECRET_KEY` rotation with re-encryption, API token expiry/rotation
  policy, tamper-evident audit hash chain plus optional S3 Object Lock/WORM
  export. Done when: MFA/step-up/rotation tests pass and audit tamper is
  detected.
- **P30-09 Prioritization standards: CVSS v4 and SSVC (S).** Parse/display CVSS
  v4 vectors and add CISA SSVC-style decision fields (exploitation, automatable,
  technical impact) mapped by org policy alongside KEV/EPSS; explainable ranking;
  explicit unknown. Done when: fixture vectors rank as expected and UI/API/CLI/
  MCP agree.
- **P30-10 Optional credential-exposure connector (S).** BYO-key, disabled-by-
  default connector (for example an official breach/domain API) that enriches
  email/domain assets with credential-exposure findings and provenance; no
  scraping, no password storage, explicit consent. Done when: fixture response
  maps to findings with source/license and disabling removes stored data per
  retention policy.
- **P30-11 Integration and distribution breadth (M).** GitLab CI component,
  Azure DevOps task, Bitbucket pipe, VS Code/LSP diagnostics extension,
  Homebrew/Scoop/apt/rpm packaging, and deep links from Slack/Teams/Jira
  connectors. Done when: clean-host installs work and IDE fixture shows
  diagnostics from API data.
- **P30-12 Resilience and failure-injection drills (M).** Scripted drills for
  worker kill mid-scan, DB restart/failover, sensor offline buffering,
  object-store outage, queue backlog, and air-gap restore; verify no duplicate
  or lost findings and documented RPO/RTO. Done when:
  `scripts/verify-resilience` passes and runbook records measured results.

### Phase 31 - Post-quantum and cryptographic security programme (v3.6)

Deep coverage for "harvest now, decrypt later" and the classical-to-PQC
migration. Full threat model, standards tracker, and Parcelot self-hardening
requirements are in section 20.

- **P31-01 Parcelot crypto-agility foundation (L).** Versioned crypto provider
  boundary (algorithm IDs, key IDs, key-versioned formats), hybrid signatures
  for air-gap bundles and release artifacts (ML-DSA + Ed25519 dual-sign with
  explicit verification windows), TLS hybrid-group preference, explicit
  `PARCELOT_CRYPTO_POLICY`, key rotation. Done when: legacy and hybrid bundles
  both verify per policy, tampered signatures fail, rotation/re-encryption tests
  pass, and TLS negotiation test proves hybrid offered/preferred.
- **P31-02 Cryptographic inventory and CBOM engine (L).** Scan repositories,
  configs, certificates, TLS endpoints, SSH/PGP/JWT/code-signing metadata, and
  packages/images for algorithms, key sizes, curves, protocols, libraries and
  versions; emit/import CycloneDX CBOM (crypto extension) linked to assets and
  evidence; dedupe repeated usage. Done when: fixture produces a CBOM with
  crypto assets and evidence, test vectors pass, and a fuzz target runs clean.
- **P31-03 Quantum risk scoring and HNDL exposure model (M).** Classify
  Shor-vulnerable public-key crypto, Grover-weakened symmetric crypto, and
  collision-broken hashes; add data shelf-life and migration-time fields
  (Mosca inequality calculator); prioritize by long-lived confidentiality and
  signature trust; show assumptions and "CRQC date unknown" explicitly. Done
  when: fixture scoring tests pass and UI/API/CLI/MCP explain every rank.
- **P31-04 Live crypto posture checks (L).** Scheduled TLS negotiation and
  certificate-chain checks (signature algorithms, key sizes, expiry, hybrid
  group presence, protocol versions, HSTS), DNSSEC algorithm inventory, DKIM
  key type/selector, MX STARTTLS, SSH host-key inventory via optional sensor,
  and API/JWT algorithm checks. Done when: classical and hybrid fixture
  endpoints produce expected findings with evidence; drift raises alerts.
- **P31-05 Signing and supply-chain crypto inventory (M).** Inventory package
  signatures (npm/PyPI attestations), container cosign/Sigstore signatures,
  SBOM attestations, GPG/SSH git commit signing, code-signing certificates, and
  firmware/secure-boot artifacts via modules; flag quantum-vulnerable signing
  algorithms and expiry. Done when: fixtures cover each signing type and report
  PQ readiness status.
- **P31-06 PQC migration planner and readiness reporting (M).** Per-asset and
  per-repo ordered migration plan: enable hybrids, replace algorithms, rotate
  keys/certs, upgrade libraries/HSM/firmware/CA dependencies; ticket/PR
  guidance (no auto code changes); readiness scorecard by milestone; evidence
  export for audits. Done when: fixture repo yields an ordered plan with
  evidence and re-scan reflects completed steps.
- **P31-07 Quantum Watch standards tracker (S).** Subscribe to NIST, BSI,
  ENISA, NSA/CNSA, CA/B Forum, IETF, OpenSSF, and research news; match by
  explicit identifiers/dates; show "what changed, what to verify, affected
  profiles"; neutral wording, no alarmism; stale state visible. Done when:
  fixture standards update creates a brief and timeline entry with confidence.
- **P31-08 PQC compliance profiles and data (M).** Profiles for NIST IR 8547
  transition, CNSA 2.0, BSI TR-02102, EU NIS2/ENISA guidance, and CRA crypto
  evidence; map findings, CBOM, and migration plan to profile controls;
  versioned profiles with source citations and "not legal advice" note. Done
  when: fixture evidence pack validates and profile version changes are
  tracked.
- **P31-09 Parcelot signing-key custody and self-hardening (L).** Optional
  PKCS#11/HSM (SoftHSM fixture) for release/bundle signing keys, key ceremony
  and backup encryption policy, docs for TPM/secure boot, PQ-ready release
  signing/verification scripts, and crypto threat model update. Done when:
  SoftHSM fixture signs/verifies, ceremony runbook drill passes, and release
  verification proves dual-signature policy.
- **P31-10 Crypto module and fixture corpus (M).** Implement `crypto` module
  type with OpenSSL config, X.509, JWT/JOSE, SSH, and PGP parsers; add a
  pinned test-vector corpus and fuzz tests; optional weak-crypto detections
  surface through the existing SAST module path, not a new SAST engine. Done
  when: edge-case corpus passes and no parser crash/panic under fuzz.
- **P31-11 Internal service TLS/mTLS crypto posture (M).** Inventory
  service-to-service TLS/mTLS configuration where visible (Helm/Compose
  manifests, service mesh configs), verify Parcelot's own clients/servers
  prefer hybrid groups and document explicit fallback; monitor exceptions.
  Done when: matrix tests prove hybrid preferred and fallback is audited.
- **P31-12 PQC education and readiness drill (S).** Publish dated "PQC
  explained" guide, migration playbook, and Q-day tabletop drill runbook
  (announcement -> inventory -> prioritization -> migration -> verification)
  with authoritative source links; no fear-based claims. Done when docs are
  published and the drill runbook is tested.

### Phase 32 - Optional AI provider integration and grounded enhancement (v3.7)

Everything in Phase 32 is optional and disabled by default. Parcelot must remain
fully functional with zero AI provider configured; the deterministic evidence,
CLI, REST, MCP, scanners, and coding-agent workflows never require it. Full
design, provider list, use cases, budgets, and safety model are in section 22.

- **P32-01 Provider connection model and encrypted secrets (L).** Migration for
  `ai_providers` (org-scoped, protocol, base URL, default model, status, last
  test/error, created/updated), sealed API keys under `PARCELOT_SECRET_KEY`,
  write-only key handling, key rotation, delete/revoke, audit. Done when keys
  never appear in API/CLI/MCP/logs/audit, tenant isolation tests pass, and
  provider CRUD round-trips without returning key material.
- **P32-02 Provider presets and protocol adapters (L).** Predefined presets
  (OpenAI, Anthropic, Google Gemini, Azure OpenAI, Mistral, Groq, OpenRouter,
  DeepSeek, xAI, Together, Fireworks, Ollama/LM Studio/llama.cpp local, custom
  OpenAI-compatible) plus normalized request/response adapters, model listing
  where supported, bounded responses/timeouts, and `test connection`. Done when
  fixture HTTP servers prove headers/paths/usage parsing/error redaction for
  each protocol without real network calls.
- **P32-03 Scope and project/use-case policy (M).** Org enable/disable, per-
  project opt-in (all projects or selected projects), per-use-case toggles and
  model selection, cached/deterministic fallback when disabled. Done when a
  project with AI off produces byte-identical existing behavior and policy
  precedence tests cover org/project/use-case.
- **P32-04 Usage ledger, pricing and atomic budgets (L).** Record requests,
  prompt/completion/cached/reasoning tokens, estimated/actual cost with pricing
  version/provenance, latency, outcome, provider/model, project and use case;
  budgets per org/project/use-case/day/month and single-request caps; atomic
  reservation/check prevents concurrent overspend; hard stop, soft alert,
  reset, and usage summary. Done when concurrency tests cannot exceed a hard
  budget, unknown pricing is labeled, and all surfaces show usage/source.
- **P32-05 Async analysis jobs and AI-artifact storage (M).** Queue-based
  enrichment jobs with bounded context, prompt versioning, output stored as
  separate AI-generated artifact with citations to findings/evidence and
  explicit "AI-generated, not evidence" label; deterministic fallback and
  retries. Done when output never overwrites raw findings/evidence and stale/
  deleted inputs invalidate or mark outputs.
- **P32-06 Use cases: triage, PR/issue drafting, Watchtower/news, codebase
  context, remediation (L).** Ship opt-in use-case templates with citation
  requirements and no invented IDs: finding explanation/fix guidance, PR and
  issue description improvement, threat/news analysis restricted to matched
  IDs, codebase/build context summarization, remediation plan/release-note
  drafting. Done when golden fixtures verify citations/refusals and no
  automated write/approval/merge occurs from AI output.
- **P32-07 Settings UI and usage dashboard (M).** AI providers tab with preset
  picker, write-only key field, test connection, project overrides, use-case
  toggles, budget controls, usage/cost charts, hard-stop state and alerts;
  1440/390 Ink/Paper, axe clean. Done when UI actions call existing API routes
  and disabled state is clearly visible.
- **P32-08 CLI and MCP parity (M).** `parcelot ai provider|usage|explain...`
  commands and MCP read/preview tools under same scopes, redaction, preview/
  confirm rules; read-only tokens can inspect usage but cannot write. Done when
  API coverage map, generated docs, and CLI/MCP safety tests pass.
- **P32-09 Privacy, prompt-injection and egress protection (L).** Treat all
  repository/advisory/news text as untrusted data in delimited prompt blocks;
  no tool execution from model output; redact secrets before sending; explicit
  operator consent per provider; honor `PARCELOT_OFFLINE_MODE` (local
  providers only); SSRF-safe custom base URLs; audit metadata without storing
  raw prompts by default; configurable data-minimization. Done when adversarial
  fixtures cannot trigger writes/exfil and offline mode blocks remote providers.
- **P32-10 Quality evaluation, caching and kill switch (M).** Evaluation set
  with citation accuracy, refusal on unknown IDs, injection resistance, cost/
  latency budgets; response cache keyed by prompt version+inputs+model;
  per-provider circuit breaker/kill switch; automatic disable on repeated
  failures. Done when evals run in CI, cache respects tenant isolation, and
  kill switch stops calls immediately.
- **P32-11 Optional coding-agent bridge documentation (S).** Document that CLI
  + MCP with a user's coding agent is the zero-provider alternative and cannot
  be silently replaced by AI provider mode; add examples for common agents.
  Done when docs/Connect page explain both paths and no feature requires an AI
  provider.
- **P32-12 Trust, retention and cost provenance docs (S).** Document provider
  data handling, token/cost estimation limits, pricing source/date, budget
  semantics, deletion of provider data, and admin audit. Done when trust center
  and docs link to evidence and tests prove provider deletion clears secrets/
  cached outputs per retention policy.

---

## 8. Sequencing and first 90 days

Recommended order (dependencies respected):

1. **Weeks 1-2:** P21-01 evidence/risk schema, P21-02 module protocol skeleton,
   P21-04 benchmark harness baseline, P21-06 trust/provenance docs.
2. **Weeks 3-5:** P21-03 SARIF ingestion, P21-05 ecosystem wave 1, P22-01 risk
   signal registry, P22-02 static archive analyzer, P22-04 malicious feeds.
3. **Weeks 6-9:** P22-03 detonation, P22-05 `shield` with policy/offline cache,
   P22-06 overrides, P23-01/P23-02 delta engine, P23-03 watchtower.
4. **Weeks 10-13:** P22-07/P22-08 risk surface + adoption kit, P21-07 agent
   discovery, P23-04 signed snapshots, P23-07 freshness UI, P24-02 security
   engine consolidation and P24-08 artifact malware scanning; then reassess with
   measured benchmarks.

Do not start Phase 25-26 until Phase 21 foundation and Phase 22 prevention have
merged gates. Phase 24 depends on P21-02/P21-03. Phase 27-28 follow proof from
earlier phases. Phase 29 depends on P29-01 verified assets and P21-02 worker
isolation; it can start after P24-10 (attack-surface modules) or in parallel
once those gates exist. Phase 30 items are independently shippable after
P21-02/P21-03; start P30-01/P30-02 and P30-08 earlier if customers ask for
repository hardening or MFA, and keep P30-03 admission behind policy-as-code
tests. Phase 31 depends on P30-08 (key rotation/audit hardening), P21-02
(module isolation), and P29-01 (verified assets for live crypto checks);
P31-01/P31-09 (Parcelot's own cryptography) can start immediately after
P30-08 because it protects Parcelot's own trust chain. Phase 32 (optional AI
providers) is independent of the scanning phases except for using the shared
secrets/store/job/audit patterns; start P32-01/02 only after the schema and
module boundaries stabilize, and keep every AI feature behind an explicit
org/project/use-case opt-in.

Release cuts:

- **v3.0 (Phase 21-22):** module protocol, generic ingestion, risk signals,
  install gate, malicious feeds, benchmarks/trust baseline.
- **v3.1 (Phase 23-24):** watchtower, signed snapshots, mitigation generator,
  tiered reachability, security/malware/threat scanning suite (SAST/secrets/IaC/
  container/DAST via engines, ClamAV/YARA artifact malware scanning, indicator
  matching, opt-in attack-surface modules), security graph.
- **v3.2 (Phase 25-26):** AI-BOM, MCP/skill scanner, AARTS engine/agent-guard,
  staged campaigns, auto-merge policy.
- **v3.3 (Phase 27-28):** platform/ecosystem breadth, enterprise IAM depth,
  community packs, public superiority proof.
- **v3.4 (Phase 29):** live project defense: verified asset/scope model, email
  security posture and drift, DNS/domain integrity monitoring, live app checks,
  authorized DAST scans, optional passive L2 network sensor, IDS/WAF log ingest,
  and live exposure correlation.
- **v3.5 (Phase 30):** repository/CI hardening, policy-as-code + admission
  gate, CBOM/PQC inventory, model artifact scanning + MCP gateway, case
  management, host/mobile coverage, Parcelot MFA/step-up/audit hardening,
  CVSS v4/SSVC, integrations, resilience drills.
- **v3.6 (Phase 31):** post-quantum programme: Parcelot crypto agility and
  hybrid signing, CBOM/crypto inventory engine, quantum/HNDL risk ranking, live
  crypto posture, signing crypto inventory, PQC migration planner, Quantum Watch
  standards tracker, PQC compliance profiles, HSM/PKCS#11 key custody, crypto
  module corpus, mTLS posture, education/readiness drill.
- **v3.7 (Phase 32):** optional AI provider integration: encrypted provider
  connections and presets, OpenAI-compatible/Anthropic/Gemini/local adapters,
  per-project/use-case scoping, usage/cost ledger with atomic budgets and hard
  stops, async grounded enrichment artifacts, PR/news/triage/remediation use
  cases, UI/CLI/MCP parity, privacy/injection/egress guards, evals and kill
  switch. Zero-provider installs remain fully functional.
  Total programme estimate: ~340 person-weeks core (see 14.1; excludes Phase
  32, which adds about 35-45 person-weeks).

---

## 9. Verification and superiority gates

Every phase closes only when these hold:

- `go test ./...`, `go vet ./...`, race DB tests on scratch database, web
  typecheck/lint/build, Playwright zero-skip E2E with axe and visual baselines,
  `./scripts/verify` (static + runtime where applicable).
- New migrations apply from empty and from previous release; no edited
  historical migration; OpenAPI/client/docs/CLI/MCP coverage generated and in
  sync; version/schema checks updated.
- Offline path proven for every new network/data feature (`PARCELOT_OFFLINE_MODE`
  or signed local bundle). No feature silently requires SaaS.
- Security evidence: new untrusted execution paths have sandbox probes, SSRF/
  secret/tamper tests, and audit rows; no new code path executes scanner/module/
  agent code in `parcelot-api`.
- Scanning safety evidence: malware/security fixtures (benign and malicious
  test strings, never live samples), YARA/ClamAV fixture hits, indicator-feed
  match/stale tests, authorization refusal for out-of-scope active scans,
  rate-limit/lock tests, and secret redaction tests.
- Live monitoring evidence: DNS/email fixture zones and drift tests, TLS/header
  fixture app checks, passive sensor PCAP/network-namespace fixtures with a
  zero-probe guarantee, log-format normalization fixtures, and kill-switch/
  maintenance-window tests.
- Hardening/response evidence: repository/CI fixture configs, policy simulation
  and admission fixture workloads, CBOM fixture, unsafe-model fixture, case
  lifecycle/ticket sync tests, MFA/step-up/key-rotation/audit-tamper tests, and
  resilience drill results.
- Measured claims: each wedge has a command, fixture, and before/after number in
  docs; theories/inferences are labeled, never presented as measurements.
- Regression guard: provider matrix, parser corpus, lockfile parity, evidence
  grade, freshness states, and existing 133+ E2E flows stay green.

Public comparison policy: publish methodology and raw outputs, not "we beat X"
headlines. Where we lack parity, state it in the comparison page and link the
roadmap item.

---

## 10. Licensing, scope boundaries, and risks

- **Licenses:** MIT core. Renovate AGPL stays a separate process (ADR 0002).
  Third-party engine licenses (Semgrep CE LGPL/rules restrictions, ZAP,
  Checkov, Gitleaks, Nuclei templates, ScanCode/ORT), malware engine/rule sets
  (ClamAV signature DB terms, YARA rule pack licenses), and threat indicator
  feeds require per-adapter license review and no rule/signature/data bundling
  without permission. Proprietary vendor data (Socket, Snyk, Patchstack, Gen)
  is connector-only with customer keys and no redistribution. OSV/GHSA/NVD/KEV/
  EPSS/CWE/OpenSSF/CSAF feeds keep their licenses and attribution in provenance.
- **Scope boundaries (do not build):** a new Renovate, a new Trivy/Snyp/Grype/
  Syft, a new SAST engine, full cloud CNAPP, consumer security suite, bot/EDR,
  uncontrolled active exploitation/pentesting or brute force, destructive
  external scanning, live malware sample distribution, automatic third-party
  upload of customer artifacts (e.g., VirusTotal), a full NDR/IDS product or
  packet-injection/ARP-poisoning tool, a proprietary threat-research
  lab competing on volume, or unrestricted write-capable MCP/agents.
- **Partner-only or explicitly not planned:** endpoint AV/EDR, full NDR/SOC,
  full CSPM/CNAPP, dark-web scraping or stealer-log collection (licensed API
  connectors only), becoming a CA/registrar/CNA, credential stuffing or
  brute-force services, live malware sample distribution, full human pentest
  services, legal/license determinations, and password management.
- **Risk: false positives and trust.** Install-time blocking is high stakes.
  Mitigate with explainable signals, warn-first defaults, explicit org policy,
  easy audited override, offline signed decisions, and canary rollout.
- **Risk: malicious package detonation safety.** Run only in disposable
  sandbox with no uncontrolled egress; never on the control plane; treat output
  as untrusted evidence; legal review for sample storage.
- **Risk: operational complexity.** New capabilities increase binaries/modules
  only when isolation demands it; prefer extending existing contracts; keep
  single-node low-resource path working and tested.
- **Risk: vendor-data dependence.** Connectors must be optional; Parcelot's
  default path must work with open data only and clearly display what is stale
  or missing.
- **Risk: agent guard bypass.** Hooks can be stripped or hosts differ; test
  tamper detection, fail-closed enterprise profiles, and adapter conformance;
  never claim protection beyond tested hosts.
- **Open owner items:** R-02 agent apply production credentials; R-03 name
  clearance/trademark before commercial use.

---

## 11. Sources (accessed 2026-12-31)

- Gen Digital: https://www.gendigital.com/us/en/ ,
  https://ai.gendigital.com/agent-trust-hub ,
  https://ai.gendigital.com/skill-scanner ,
  https://www.gendigital.com/blog/news/company-news/ai-agent-runtime-security ,
  https://github.com/gendigitalinc/aarts
- Socket: https://socket.dev/ , https://socket.dev/features ,
  https://socket.dev/features/firewall ,
  https://socket.dev/features/reachability ,
  https://socket.dev/features/dependency-search
- Snyk: https://snyk.io/ , https://snyk.io/platform/ , https://snyk.io/evo/
- Aikido: https://www.aikido.dev/ ,
  https://llms.aikidosecurity.com/what-is-aikido-security ,
  https://www.aikido.dev/platform/code , https://www.aikido.dev/platform/cloud ,
  https://www.aikido.dev/platform/attack , https://www.aikido.dev/platform/protect
- Patchstack: https://patchstack.com/ , https://patchstack.com/rapidmitigate/ ,
  https://docs.patchstack.com/api-solutions/threat-intelligence-api/overview/
- CERT Polska Artemis: https://github.com/CERT-Polska/Artemis ,
  https://artemis-scanner.readthedocs.io/en/latest/features.html
- Adjacent references retained from earlier research:
  [technology-landscape.md](../research/technology-landscape.md) and
  [competitive-analysis.md](../research/competitive-analysis.md).

---

## 12. Long-horizon product horizons (v4 and v5 candidates)

Phases 21-30 are the committed v3.x programme. The items below are planned
candidates, not commitments, with explicit exit criteria before they enter a
release.

### 12.1 v4 candidates (after v3.5 proof gates)

| ID | Candidate | Why it matters | Exit criterion |
| --- | --- | --- | --- |
| H4-01 | Threat hunting workbench and retro-hunting | Let analysts query the graph and re-run YARA/IOC/signal rules over historical artifacts (hashes, versions, rule versions preserved) | Saved hunts API/CLI/MCP/UI, bounded queries, retro-run produces versioned findings without altering old evidence |
| H4-02 | Zero-day response automation | When a critical KEV/new-advisory match lands, run one approved org playbook: rank, notify on-call, block via policy, queue fix PR, snapshot evidence | Fixture KEV arrival triggers playbook with human approval gates and full audit; no uncontrolled writes |
| H4-03 | Air-gap package bundle builder | Offline/regulated teams need approved packages available without internet; pairs with `shield` and policy | Signed bundle of approved package versions/registries built from lockfile + policy; verified offline install test |
| H4-04 | Unified external finding import | Teams have existing scanners/pen tests; being the system of record requires ingesting them | Adapters/fixtures for DefectDojo, Nessus/Qualys-style exports, SARIF/CSV/JSON, dedupe/correlation, source preservation |
| H4-05 | Cloud/Kubernetes posture ingest (not CSPM) | Correlate deployments, IAM and cluster findings without building a CNAPP | Signed module adapters or SARIF ingest for Prowler/Kubescape/Trivy Operator; attack-path correlation fixture |
| H4-06 | Secrets prevention and lifecycle | Detection after commit is late; add push/pre-receive hooks, git-history scan on onboarding, rotation playbooks, optional honeytokens | Pre-commit/push hook blocks fixture secret; history scan finds seeded secret with redaction; rotation checklist task |
| H4-07 | Auditor portal and continuous compliance | Auditors need scoped read-only access and repeatable evidence, not screenshots | Time-bound read-only external role, control test schedules, evidence pack export verified |
| H4-08 | Public customer trust portal per release | Product makers can publish SBOM/VEX/advisory status for their own customers from Parcelot | Scoped public/private release page with signed SBOM/VEX and no tenant leakage; opt-in |
| H4-09 | Vulnerability disclosure and CVE/OSV helper | Maintainers using Parcelot can draft advisories, request CVEs/OSV IDs, and track disclosure timelines | Advisory draft from finding with affected ranges, private-to-public workflow, OSV JSON export; no auto-publish |
| H4-10 | Plugin marketplace and verification service | Scale the ecosystem beyond signed local modules | Registry index with search, compatibility, signatures, permission review checklist; reference third-party modules |
| H4-11 | Local/remote grounded assistant GA | Turn evidence into plain-language answers while keeping data local | Evaluation set with citations, injection resistance, opt-in model config, zero writes without confirmation |
| H4-12 | Image base tracking and hardened-image guidance | Containers are most of production attack surface | Base image lineage, rebuild/remediation suggestions, digest drift alerts, policy integration |
| H4-13 | i18n, RTL, and accessibility depth | Global adoption and public-sector use | UI string externalization, RTL/dark/light checks, WCAG 2.2 AA audit plus documented AAA gaps |
| H4-14 | Opt-in cross-org benchmark network | Compare posture/scan performance against peers without exposing tenant data | Explicit opt-in, anonymized aggregates, k-anonymity threshold, withdrawal deletes data |
| H4-15 | Managed hosting option (only if decided) | Some teams want zero-ops without losing self-host path | Same binaries, documented data handling, billing/SSO; decide via ADR, never fork the core |

### 12.2 v5 research spikes (timeboxed, evidence-first)

| ID | Research question | Timebox | Decision output |
| --- | --- | --- | --- |
| H5-01 | Policy compiler: one policy model compiled to install-gate, admission, WAF/ingress, and agent-guard | 5 days | ADR with semantics, conflict rules, simulation tests |
| H5-02 | eBPF/runtime evidence beyond opt-in uploads | 5 days | Feasibility, privacy model, kernel/platform matrix, go/no-go |
| H5-03 | Own call-graph reachability vs adapters | 5 days | Measured precision/recall/cost on pinned corpus; buy/build decision |
| H5-04 | Predictive risk forecasting | 5 days | Show whether time-series signals beat static KEV/EPSS ranking; publish uncertainty or reject |
| H5-05 | Federated threat intelligence between Parcelot instances | 5 days | Signed sharing protocol, privacy/legal model; prototype only if safe |
| H5-06 | Post-quantum migration automation | 3 days | CBOM-driven migration plan generator, no auto-code changes |
| H5-07 | Security digital twin of deployments | 5 days | Simulate change impact (new package/port/policy) on graph; value test with users |
| H5-08 | Embedded/OT modules (Yocto/Buildroot firmware SBOM, Modbus/OT monitoring) | 3 days | Partner-only vs module ecosystem decision |
| H5-09 | Local LLM quality for triage explanations | 5 days | Offline eval set, citation accuracy, resource needs; reject if it hallucinates |
| H5-10 | Formal policy/correctness verification | 5 days | Whether formal methods improve policy engine safety within budget |

---

## 13. Architecture and data-model blueprint (conceptual)

No SQL here; migrations remain the source of truth. New domains follow the
existing store/API/worker patterns.

### 13.1 New domain entities

- **Assets:** `assets` (kind: domain, mail_domain, endpoint, ip, certificate,
  repository, image, host, sensor, ai_component), `asset_scopes` (verified
  ownership proof, approver, expiry, signed scope), `observations` (time-series
  measurements with source and hash), `drift_events` (before/after, observation
  refs).
- **Signals and risk:** `risk_signals` (signal id/version, subject purl/asset,
  evidence, confidence, expiry), `package_signals`, `signal_registry` metadata
  and docs links.
- **Modules and engines:** `modules` (manifest, digest, signature, type,
  capabilities, compatibility), `module_runs`, `engine_adapters` config;
  worker leases extend existing scan contract rather than duplicating queue
  logic.
- **Policies:** `policies`, `policy_tests`, `policy_evaluations`,
  `policy_exemptions` (scope, approver, expiry, reason); one schema used by
  gates, install shield, admission, and agent guard.
- **Cases:** `cases`, `case_events`, `case_links` (finding/asset/scan),
  SLAs and external ticket links; immutable timeline events.
- **AI/agent:** `ai_bom_assets`, `agent_events`, `aarts_verdicts`,
  `mcp_servers`, `skills`; raw untrusted text flagged and separated from
  facts.
- **Network/live:** `sensors`, `sensor_events` (metadata-only default),
  `live_checks`, `dns_records`, `mail_domains`, `tls_observations`,
  `ct_watch`.
- **Intelligence:** `intel_sources` (license, freshness SLO, owner),
  `intel_snapshots` (digests, signature, provenance), `delta_events` (typed
  changes), `watch_subscriptions`.
- **Crypto:** `crypto_assets` (key, cert, protocol endpoint, library,
  signing identity, code usage), `crypto_usages` (purpose, algorithm, key
  size, quantum class, evidence), `cbom_snapshots` (CycloneDX CBOM digest),
  `quantum_risk_profiles` (assumptions, shelf-life, migration window, version).
- **Artifacts:** extend existing immutable artifact store with quarantine
  metadata, retention class, legal hold, WORM/S3 Object Lock option; hashes
  always recorded.
- **Retention:** per-tenant retention classes for observations/events/audit,
  legal hold override, bounded payload sizes, redaction metadata.

### 13.2 Event contract (`parcelot.event.v1`)

Typed events for internal automation and outward webhooks/SIEM: id, type,
tenant, actor, timestamp, schema version, subject refs, evidence refs,
`untrusted` flag (for text derived from repositories/advisories/news), and
bounded payload. Core types: `advisory.changed`, `kev.added`,
`epss.changed`, `package.risk.changed`, `asset.observed`, `asset.drifted`,
`scan.completed`, `finding.created|updated`, `policy.evaluated`,
`case.updated`, `sensor.alert`, `agent.verdict`, `module.run`. Webhooks are
HMAC-signed, replay-protected, retry-bounded, and documented in OpenAPI.

### 13.3 Deployment topologies to test and document

| Topology | Target user | Requirements |
| --- | --- | --- |
| Single-user Compose | Solo dev / small team | 2 cores, 2 GB; no external object store |
| Low-resource single node / Pi | Homelab, edge, small org | `PARCELOT_LOW_RESOURCE`, bounded workers, documented memory/CPU |
| HA API + external workers | Enterprise | 2+ API replicas, leader leases, shared Postgres, S3-compatible store |
| Kubernetes / k3s (Helm) | Platform teams | Same images, admission gate optional, network policies doc |
| Air-gapped | Regulated/defense | Offline image bundle, signed intel/rule bundles, local registries, no egress |
| Optional sensor network | LAN/VPC monitoring | `parcelot-sensor` with scoped token, passive capture only, encrypted buffer |

### 13.4 Threat model additions (STRIDE summary)

| Threat | Boundary | Control |
| --- | --- | --- |
| Malicious package install scripts/detonation escape | Worker/sandbox | bubblewrap, seccomp, zero caps, cgroups, no/controlled egress, quotas, probes |
| Malicious signed/unsigned module | Module runner | Signature verify, digest pin, capability manifest, worker isolation, resource limits |
| Cross-tenant data access | API/store | Org/project ACLs, parameterized queries, tests per endpoint, scoped tokens |
| Secret exposure via scans/logs/MCP | Outputs | Redaction at source and response, access-controlled evidence, no secrets in logs |
| SSRF via provider/registry/feed URLs | HTTP clients | Egress guard, host validation, DNS/IP checks (existing), private mirror allowlist |
| Prompt injection via repo/advisory/news text | Assistant/agents | Untrusted flag, no tool writes from untrusted text, deterministic query layer, citations |
| Sensor captures sensitive payloads | Sensor | Metadata-only default, local config, encryption, retention policy, no payload upload |
| Parcelot supply chain compromise | Build/releases | Signed releases, SBOM/SLSA provenance, pinned deps, CI hardening, dependency audit |
| Audit tampering | Audit store | Append-only/hash chain, WORM export, admin separation, alerts |
| Active-scan legal/abuse misuse | Live scanning | Verified ownership, scope allowlist, rate limits, kill switch, audit, docs |

### 13.5 Performance and capacity budgets

Budgets are targets until re-measured; current baseline numbers come from
`docs/operations/performance.md` (v2.3.0 measurements: board p50 13.18 ms at
seeded 8 projects/705 findings, ~460 ms at 200 projects/100k findings;
`/dependency-packages` p50 14.34 ms; medium-repo CLI scan warm ~64 ms).
Set regression CI thresholds against whichever baseline applies, and document
both sizes for every hot query. Hot API reads p95 under 200 ms at seed size;
large-portfolio targets improve each release or publish the residual limit.

---

## 14. Delivery programme: team, effort, milestones, risks, decisions

### 14.1 Effort estimate (inference, not measured)

Sizes map to S=1, M=3, L=6 person-weeks at a senior maintainer. Totals below
are planning estimates; validate each phase with a 2-day spike before
committing dates.

| Phase | Scope | Estimate (person-weeks) |
| --- | --- | --- |
| 21 | Foundation, module protocol, benchmarks, trust | ~25 |
| 22 | Install-time prevention, risk signals, shield | ~31 |
| 23 | Freshness, watchtower, mitigation generator | ~22 |
| 24 | Security/malware/threat scanning, reachability, graph | ~49 |
| 25 | Agentic safety, AI-BOM, AARTS, agent guard | ~36 |
| 26 | Staged remediation, verification, auto-merge | ~19 |
| 27 | Language/platform/scale breadth, DR | ~21 |
| 28 | Enterprise trust, community packs, proof | ~16 |
| 29 | Live project, email, DNS, network sensor | ~39 |
| 30 | Repo/CI hardening, admission, CBOM, cases, MFA, drills | ~38 |
| 31 | Post-quantum: crypto agility, CBOM, HNDL, live crypto, planner, custody | ~44 |
| 32 | Optional AI providers, budgets, grounded use cases, UI/CLI/MCP, safety | ~40 |
| **Total** | Phases 21-32 | **~380 (about 7.3 person-years core)** |

Add roughly 25-35% for reviews, support, docs, bugfix, and hardening
overhead. MVP slice (Phase 21 + Phase 22 + P23-01..03 + P30-01/02/08) is about
75-80 person-weeks, roughly 4-5 months for four focused engineers. This is a
planning inference; measure with actual velocity after Phase 21.

### 14.2 Team topology (minimum viable programme)

- 1 tech lead/architect (module protocol, policy, security boundaries, ADRs).
- 2 Go backend engineers (workers, API, store, connectors, scanner modules).
- 1 frontend engineer (React console surfaces, a11y/perf, machine discovery).
- 1 security engineer/researcher (signals, rules, fixtures, red-team, threat
  intel licensing, pen-test coordination).
- 0.5 DevOps/release engineer (CI, signing/SLSA, packaging, drills, Helm).
- 0.5 DevRel/docs (persona quickstarts, module authoring, community, migration
  guides).
- 0.25 designer (design system additions, graph/timeline views).
- External security review/pen test before v3.1 (security scanning + shield)
  and v3.2 (agent guard/AARTS), plus license/legal review for new data sources.

### 14.3 Milestones and gates

| Milestone | Release | Gate |
| --- | --- | --- |
| M0 Foundation | v3.0-alpha | Module protocol + SARIF ingest + benchmark harness + trust docs green |
| M1 Prevention | v3.0 | `shield` decision/audit/offline proof; malicious feeds; risk page; zero-skip E2E |
| M2 Context | v3.1 | Watchtower + signed snapshots + security/malware/threat suite + reachability tiers + graph; external scan safety review |
| M3 Agentic + fix | v3.2 | AARTS L1-L3 tests + agent-guard demo + AI-BOM/MCP scanner + staged campaign rollback proof; agent red-team |
| M4 Everywhere | v3.3 | Platform matrix, ecosystem wave 2, DR/restore drill, community packs |
| M5 Live defense | v3.4 | Verified assets, email/DNS/live checks, authorized DAST, passive sensor zero-probe proof |
| M6 Hardened | v3.5 | Repo/CI posture, admission gate, CBOM, cases, MFA/step-up, resilience drills, public superiority evidence page |
| M7 Post-quantum | v3.6 | Hybrid Parcelot signing, CBOM/quantum risk, live crypto posture, PQC migration planner, Quantum Watch, HSM custody, readiness drill |

### 14.4 Risk register

| Risk | Likelihood | Impact | Mitigation | Trigger to act |
| --- | --- | --- | --- | --- |
| Scope creep across 10 phases | High | High | Phase gates, cut list, MVP first, backlog discipline | Any phase > 120% estimate |
| False positives erode trust | Medium | High | Warn-first defaults, explainable signals, canary, override + feedback loop | Block-rate spike or appeal rate > threshold |
| Sandbox/detonation escape | Low | Critical | bwrap + seccomp + no/controlled egress + quotas + probes + external review | Any probe failure or CVE in runtime |
| Data license violation | Medium | High | License registry, connector-only proprietary data, CI license audit | New source without license entry |
| Malicious module/plugin | Medium | High | Signature + digest pin + capabilities + isolated worker + registry review | Unsigned/undeclared capability attempt |
| Active-scan misuse/out-of-scope | Medium | High | Ownership proof, signed scope, rate limits, kill switch, audit, docs | Any refused-scope alert |
| Sensor privacy complaint | Medium | Medium | Metadata-only default, local config, encryption, retention, legal review | Any payload capture enabled |
| AI hallucination/injection | Medium | High | Facts/AI separation, citations, deterministic query layer, adversarial tests, feature flag off | Eval failure |
| Performance regression | Medium | Medium | Benchmark CI budgets, visible-rows-first queries, load fixtures | p50 budget exceeded |
| Upstream engine/API drift | High | Medium | Pinned digests, adapter tests, recorded fixtures, version checks | Pinned image/API mismatch |
| Team capacity/bus factor | Medium | High | Docs-as-code, execution ledger, small reviewable changes, ADRs, pairing | Any phase blocked > 1 week |
| Trademark/name clearance | Medium | High | Complete R-03 before commercial use; legal review | Any commercial launch |

### 14.5 ADR backlog (decide before phase starts)

- ADR 0004: module protocol v1 trust/signing/capability model (before P21-02).
- ADR 0005: verified asset/scope/observation model and ownership proofs (before P29-01).
- ADR 0006: policy-as-code language/semantics (native vs Rego/CEL) (before P30-03).
- ADR 0007: optional sensor trust boundary, capture scope, token model (before P29-06).
- ADR 0008: risk signal scoring/explanation contract (before P22-01).
- ADR 0009: optional assistant architecture/local-model boundary (before P25-07).
- ADR 0010: plugin registry governance and revocation (before P28-03/P30/P25).
- ADR 0011: admission webhook/controller failure semantics (before P30-03).
- ADR 0012: retention, legal hold, WORM/audit hash chain (before P30-08).
- ADR 0013: proprietary connector data handling and deletion policy (before P23-06).
- ADR 0014: active scan authorization proof and abuse policy (before P29-05).
- ADR 0015: live check scheduling/rate budgets (before P29-04).
- ADR 0016: i18n/accessibility release bar (before H4-13).
- ADR 0017: crypto-agility provider boundary, hybrid signature/bundle format,
  key rotation and verification windows (before P31-01/P31-09).
- ADR 0018: CBOM schema/extensions and quantum-risk classification
  (Shor/Grover/classical, assumptions, versioning) (before P31-02/P31-03).

---

## 15. Coverage audit backlog (systematic, beyond named phases)

This list is reviewed each release; items graduate into tasks when evidence
justifies them.

### 15.1 Ecosystem and manager coverage audit

The [parser coverage audit](../development/parser-coverage.md) records the
current corpus, inventory-only ecosystems and gaps. Compare the remaining
formats against the Renovate and Dependabot manager lists at release review.
P27-01 covers the second ecosystem wave. P30-07 retains mobile corpus work.
Also check monorepo detection, vendored directories and manager version drift. Every unsupported lockfile must keep the
existing explicit "no high-confidence parser yet" warning - never a false
clean pass.

### 15.2 Artifact and scan-class coverage audit

Track coverage by artifact: source repos, lockfiles, container images, release
archives/binaries, OS packages/hosts, mobile app packages (APK/IPA SBOM),
firmware/Yocto (optional/partner), AI models and skills/MCP manifests, CI
pipeline configs, DNS/email/TLS/live endpoints, network/IDS logs, SBOM/VEX/CSAF
documents, and external finding exports. Add a coverage table to docs that
shows for each: parser/engine, isolation, offline path, evidence grade, tests.

### 15.3 Standards and interoperability coverage

Target explicit support and export/import tests for: OSV, GHSA, NVD, KEV, EPSS,
CVSS v4, SSVC, CWE, purl, CycloneDX 1.6 (incl. ML-BOM/CBOM extensions), SPDX
2.3/3.0, OpenVEX 0.2.0, CSAF 2.0, SARIF 2.1.0, SLSA/in-toto, Sigstore, OpenAPI
3.1, MCP 2025-11-25, AARTS v0.1, OCSF plus CEF/LEEF/syslog for log ingest, and
OCSP/CRL/TLS metadata. Missing formats become explicit adapters or documented
non-goals.

### 15.4 Persona journeys to test

Solo developer (10-minute install to first finding and first fix), platform
team (fleet, policies, admission), AppSec (triage, VEX, campaigns), SOC
(SIEM, cases, sensor/log correlation), compliance/auditor (read-only portal,
evidence pack), open-source maintainer (publish guard, advisory drafting),
hosting/agency (multi-tenant orgs, email/DNS monitoring), air-gapped
operator (offline bundles, local mirrors, no egress), AI agent consumer
(read-only MCP/agents.json, preview/confirm writes). Each persona needs a
tested quickstart and a Playwright/CLI journey in CI.

### 15.5 Documentation, education, and localization

Runbooks for every operator action, module authoring guide, signal/rule
catalog with IDs and examples, secure-fix guidance beside findings, migration
guides (Dependabot/Snyk/Dependency-Track/DefectDojo), troubleshooting
decision trees, offline docs parity, i18n framework + RTL, and released
training/demo data. Docs freshness is already a CI gate; add claim check for
all numeric/business claims.

---

## 16. Superiority metrics and SLO targets (to be measured)

| Metric | Target | Measurement |
| --- | --- | --- |
| Advisory-to-affected-finding match (online) | p95 <= 15 min after source sync | Scripted fixture + mirror timestamp |
| Watchtower feed poll-to-match | Within configured poll interval (default hourly), explicit stale state | Feed fixture + scheduler test |
| Install-gate decision | p95 <= 50 ms with warm local cache | Reproducible benchmark harness |
| Agent-guard PreToolUse verdict | p95 <= 100 ms local policy | Fixture host adapter benchmark |
| Board p50 | <= 15 ms at seeded size; improve or publish residual at 200/100k | `scripts/perf-seed`, perf doc |
| Hot API reads p95 | <= 200 ms at seed size | Benchmark harness |
| Freshness SLO per feed | 100% of sources have owner/SLO; stale visibly flagged | Freshness dashboard + CI check |
| Offline restore RTO / backup RPO | RTO <= 1 h documented; RPO = backup schedule, default 24 h | Resilience drill results |
| Sensor footprint | CPU/memory targets set from measured baseline on 2-core/2GB fixture | Sensor benchmark |
| Accessibility | 0 serious/critical axe issues; 1440/390 Ink/Paper | Playwright + axe |
| Test integrity | Zero skipped tests in supported env; nightly fuzz no crash | CI + fuzz job |
| Security review | No open critical/high from external review before release gate | Pen-test report + tracking |
| MTTR / fix acceptance / regression | Measured baseline per release; trend published; no invented scores | Event-backed analytics |

---

## 17. Testing, verification, and research programme

- **Fuzzing and property tests:** dependency parsers, lockfile/range parsing,
  SBOM/VEX/CSAF/SARIF importers, module manifest parser, AARTS event/verdict
  parser, policy evaluator, sensor PCAP/DNS parsers, risk-score inputs, and
  report Markdown escaping. Nightly bounded fuzz with corpus; crash = blocker.
- **Golden and fixture corpus:** pinned parser corpus (extend every new
  ecosystem), lockfile parity matrix, YARA/ClamAV benign/malicious fixtures,
  email/DNS fixture zones, TLS/header fixture app, forge/CI config fixtures,
  log-format fixtures, recorded connector fixtures, migration apply tests from
  previous release.
- **Security assurance:** threat model updated per major release; `gosec`/
  `govulncheck`/dependency audit; secret scanning of Parcelot itself; signed
  releases + SBOM + SLSA provenance verified in CI; external penetration test
  before v3.1 and v3.2; red-team of agent guard and module sandbox; incident
  response tabletop for a Parcelot vulnerability.
- **Resilience and performance:** `scripts/verify-resilience` drills, load
  fixtures at seed and 200-project scales, regression thresholds in CI,
  published performance doc updates.
- **Research spikes before committing** (beyond H5): module protocol fuzz and
  revocation design; sandbox detonation sample handling/legal; benchmark
  fairness rules vs vendors; policy language prototype; sensor passive-only
  guarantee on real NICs; DMARC report ingestion format. Each spike produces
  an ADR or a measured note, not a feature branch without a decision.

---

## 18. Adoption, community, governance, and sustainability

- **Onboarding paths:** solo dev (install binary/Compose -> scan repo -> first
  finding/fix in under 15 minutes); team (connect forge -> scheduled scan ->
  policy -> PR gate); enterprise (SSO/SCIM -> HA -> SIEM -> evidence pack);
  air-gap (signed bundle import -> offline scan -> policy). Each path has a
  tested quickstart and demo seed.
- **Migration importers:** ingest existing data from Dependabot/Snyk/Dependency-
  Track/DefectDojo or generic CSV/SARIF so adoption does not start blank; keep
  source provenance and mark imported findings distinctly.
- **Community:** CONTRIBUTING and DCO (or CLA if chosen), module/signal/rule
  contribution templates, signed registry, good-first-issues, security policy
  and coordinated disclosure, code of conduct, public changelog and execution
  ledger, monthly benchmark/transparency report. Decide governance (BDFL now,
  contributor committee when there is sustained contribution).
- **Sustainability (open core stays MIT):** decide funding model via ADR
  (sponsorships/support/services/managed hosting) without closing core
  features; publish support policy and release cadence (monthly minor, patch
  as needed, optional LTS branch for v3.x); bus-factor plan with docs,
  pairing, and two maintainers per critical subsystem.
- **Legal and name:** complete R-03 name/trademark clearance before commercial
  use; maintain a license register for every module/engine/data source; export
  control sanity check for crypto/security features; abuse policy for active
  scanning; privacy notice for optional sensor/telemetry (default none).

---

## 19. What "done" looks like at v3.6

A user can run Parcelot fully self-hosted or air-gapped and:

1. inventory any project on any supported forge/language, scan code, secrets,
   IaC, containers, artifacts, packages, AI components, email/DNS, live apps,
   and optional network traffic with evidence and provenance;
2. prevent malicious packages before install, block risky deploys via policy
   and admission gate, and guard AI agents with AARTS-compatible checks;
3. watch advisories, threats, and live drift, get one ranked "what to do now"
   list, open a case, remediate with staged campaigns, and verify the fix;
4. prove all of it to an auditor or customer with signed bundles, SBOM/VEX/
   CSAF, audit trail, metrics, and offline reproduction;
5. use the same capabilities from UI, CLI, OpenAPI, and MCP under one
   permission/audit model - safely, with human approval outside automation for
   risky writes;
6. inventory cryptographic algorithms across code, certs, TLS, SSH/PGP,
   signing, and artifacts; produce CBOM; rank harvest-now-decrypt-later and
   long-lived signature risk; track PQC standards; plan and verify a crypto
   migration with hybrid-first defaults and PQ-ready Parcelot signing.

Every superiority claim on the public page links to a reproducible benchmark or
stored evidence artifact. Anything not yet true stays explicitly listed as a
planned task or non-goal.

---

## 20. Post-quantum and cryptographic security programme (deep dive)

The user asked for maximum coverage of post-quantum risk. This section is the
authoritative programme behind Phase 31 and P30-04. It is written to inform,
not to alarm: no cryptographically relevant quantum computer (CRQC) exists
today, and exact timelines are unknown. The rational posture is measured
crypto agility and hybrid-first migration, prioritized by data lifetime.

### 20.1 What quantum computers actually break

| Primitive family | Quantum impact | Practical rule |
| --- | --- | --- |
| RSA, DSA, Diffie-Hellman (finite field and elliptic curve), ECDSA, EdDSA (Ed25519/Ed448), ElGamal | Broken by Shor's algorithm once a CRQC exists | Replace with NIST PQC (ML-KEM, ML-DSA, SLH-DSA; HQC/FN-DSA when standardized) or hybrid classical+PQC during transition |
| Symmetric ciphers (AES, ChaCha20) | Grover gives at most quadratic speedup: AES-256 retains ~128-bit quantum security; AES-128 is halved to ~64-bit | Prefer 256-bit keys (AES-256-GCM, ChaCha20-Poly1305) everywhere; avoid 3DES/RC4/Blowfish and legacy modes |
| Hashes and HMAC (SHA-256, SHA-512, HMAC) | Preimage resistance halves (SHA-256 -> ~128-bit quantum); collision resistance is not practically broken by known quantum attacks at standard sizes | Keep SHA-256 for integrity but prefer SHA-384/512 for long-lived signatures; HMAC-SHA-256/512 and Argon2id remain acceptable; never MD5/SHA-1 |
| Password hashing / KDFs (Argon2id, scrypt, PBKDF2) | No Shor break; Grover only weakens brute force | Keep strong work factors; rotate params over time |
| Randomness (CSPRNG) | Not broken by Shor/Grover in the relevant model | Use OS CSPRNG/HSM; never custom RNG |

### 20.2 Where quantum risk lives (Parcelot coverage map)

- **Code and configuration:** hardcoded RSA/ECC keys, JWT `alg` (RS256/ES256 vs
  future PQC algs), JWK/cert pinning, TLS configs, OpenSSL/GnuTLS/NSS versions,
  SSH configs, GPG key types, XML signatures, custom crypto usage.
- **Certificates and PKI:** X.509 CA and leaf signature algorithms, key sizes,
  chain trust, code-signing certs, client certs, ACME/CA migration readiness,
  post-quantum certificate support status (IETF/CA/B work in progress).
- **Transport and services:** TLS negotiated groups/ciphers (hybrid
  X25519MLKEM768 where supported), mTLS, SSH key exchange (hybrid
  mlkem768x25519-sha256 where supported), IPsec/IKEv2 hybrid key exchange,
  VPN, DNS/DNSSEC algorithm inventory, mail TLS/STARTTLS.
- **Email authenticity and long-lived signatures:** DKIM key type/selector,
  S/MIME/CMS and PGP signatures, DMARC interplay, timestamping/archival needs.
- **Supply chain and provenance:** npm/PyPI attestations and Sigstore/cosign
  signatures (ECDSA today), SBOM/VEX/CSAF signatures, git commit signing
  (GPG/SSH), container/firmware secure boot, HSM/TPM roots of trust.
- **Parcelot's own trust chain (must lead by example):** air-gap bundle
  signatures (Ed25519 today), release binaries and SHA256SUMS Sigstore bundle
  (ECDSA today), webhook HMAC (symmetric, fine), `PARCELOT_SECRET_KEY`
  AES-256-GCM (fine, but rotation and algorithm versioning needed), session/API
  token hashing (opaque, hashed), SAML/OIDC/X.509 trust to external IdPs
  (depends on provider; inventory and document), TLS clients/servers (prefer
  hybrid when available). Migration target: hybrid ML-DSA + Ed25519 detached
  signatures with dual-verification window, versioned formats, algorithm IDs,
  and PQ-ready release scripts.
- **Data at rest and "harvest now, decrypt later" (HNDL):** backups, artifacts,
  evidence bundles, long-lived secrets, customer data, source code. Use Mosca's
  inequality: if `data_shelf_life + migration_time > time_to_CRQC`, the data is
  already at risk. Prioritize long-lived confidential data and long-lived
  signing identity over short-lived tokens.

### 20.3 Standards and timelines tracker (verify at implementation)

Exact dates move; profiles are versioned and cited.

| Source | Current known position (2026 baseline, verify) | Parcelot handling |
| --- | --- | --- |
| NIST FIPS 203 / 204 / 205 | ML-KEM (Kyber), ML-DSA (Dilithium), SLH-DSA (SPHINCS+) finalized August 2024 | Primary PQC algorithm set in inventory, policy, migration planner |
| NIST HQC / FN-DSA | HQC selected as additional KEM (2025, draft standard pending); FN-DSA (Falcon) draft pending | Mark as "watch"; support once finalized/standardized |
| NIST IR 8547 (draft) | Transition plan: deprecate 112-bit classical RSA/ECC/DH by 2030 and disallow after 2035 (draft; subject to change) | Versioned compliance profile; never hardcode draft dates as law |
| NSA CNSA 2.0 | National-security timeline to exclusive CNSA 2.0 by 2033, with software/firmware signing earlier; verify current table | Vendor/defense profile in policy packs |
| BSI (TR-02102 / quantum status) and ANSSI/ENISA | National guidance, hybrid key exchange recommended, migration guidance | EU/DE/FR profiles with source citations |
| CRA / NIS2 | Risk-management, SBOM, vulnerability handling and crypto expectations interpreted by counsel | Evidence pack + CBOM; "not legal advice" |
| IETF/browser/SSH ecosystem | Hybrid TLS group X25519MLKEM768 and hybrid SSH KEX deployed in major implementations; PQC X.509/JOSE/DNSSEC work in progress | Detect negotiated hybrid support in live checks; document gaps |

### 20.4 Principles and anti-alarmism rules

1. **Crypto agility first:** every algorithm and key format is versioned and
   replaceable without a schema rewrite; never hardcode one algorithm in a
   protocol or storage blob.
2. **Hybrid during transition:** prefer classical+PQC hybrid for key exchange
   and signatures so safety does not depend on a single new primitive.
3. **Inventory before migration:** you cannot migrate what you cannot see;
   CBOM and ownership come first.
4. **Prioritize by data lifetime and trust duration:** HNDL data, signing keys,
   CA roots, and long-lived credentials first; ephemeral sessions later.
5. **No fear scores:** show what is quantum-vulnerable, what is weakened, what
   is fine, what is unknown, and the assumptions behind every priority. The
   CRQC date is unknown and stated as such.
6. **Test vectors and downgrade safety:** PQC and hybrid implementations must
   pass known-answer tests (KATs) and fail closed on downgrade/signature
   confusion; verify libraries and formats rather than inventing crypto.
7. **Backward-compatible verification windows:** dual signatures, key IDs, and
   explicit validity windows so old in-flight evidence/bundles remain
   verifiable and auditable.
8. **Never roll your own crypto:** use vetted Go/standard libraries, OpenSSL/
   liboqs-compatible primitives where appropriate, HSMs/PKCS#11, and external
   review before production signing changes.

### 20.5 Deliverables and success criteria for the PQC programme

- Every Parcelot-shipped signature (bundles, releases, attestations) supports
  hybrid PQ verification with a documented deprecation window; dependency
  SBOM/CBOM published per release.
- Every scan target can produce a CBOM and quantum-risk ranking with evidence;
  every finding explains Shor vs Grover vs classical cause.
- Live posture dashboard shows hybrid TLS/SSH support and vulnerable
  certificates/keys for verified assets.
- Migration planner produces a prioritized, evidence-backed plan with ticket/PR
  guidance; readiness scorecard tracks progress per profile.
- Quantum Watch tracks authoritative standards updates with dated citations and
  never publishes unverified timeline claims as fact.
- Tabletop drill proves a "Q-day announcement" can be handled:
  inventory -> affected-data/signing list -> prioritized plan -> verification
  without panic or unsupported claims.

### 20.6 Non-goals for PQC

- No quantum computer simulation, quantum error-correction research, or CRQC
  prediction product.
- No invented "quantum score" that hides assumptions; no fear marketing.
- No custom cryptographic primitives, no home-grown post-quantum algorithms, no
  auto-changing production keys/certs without approval and staged rollout.
- No claim that a draft standard date is a legal deadline; profiles are
  versioned and legal interpretation is the customer's counsel's job.

---

## 21. Cross-perspective review: other lenses, overlooked uses, kill criteria

This section deliberately looks from outside the security-tool category. Each
lens produced concrete additions or guardrails.

| Lens | What it sees that we have not fully used | Concrete action |
| --- | --- | --- |
| Attacker / red team | Parcelot itself becomes a high-value target: module registry, release signing, active-scan feature abuse, sensor capture, connector tokens, supply chain of our own dependencies | Add Parcelot self-red-team exercises per release, signed module revocation, abuse-rate anomalies, scan-own-code, bug bounty/VDP for Parcelot, canary tokens in release and CI, secrets scanning of Parcelot org; verify attacker cannot turn live-scan or sensor into recon/DoS |
| Defender / SOC | Findings without detection engineering create alert fatigue; MITRE ATT&CK/OCSF mapping helps SIEM correlation; response playbooks need decision trees | Add ATT&CK/OCSF tags where honest, alert budget and dedupe metrics, per-severity routing, runbook links, on-call escalation tests; measure alert-to-action time, not alert count |
| Developer experience | Developers live in editors, terminals, PRs, and chat; every extra UI is friction | VS Code/LSP diagnostics (P30-11), pre-commit/push hooks, `parcelot fix` preview, PR comment with one action and evidence, chat-native notifications; measure time-to-first-useful-action per persona |
| SRE / platform | More scanners mean more jobs, storage, queues, and noisy retries; backup/restore is untested until drilled | Capacity budgets per worker pool, queue fairness/quotas per tenant, retention tiers, graceful degradation when feeds/DB/object store fail, SLOs and error budgets, restore drills (P30-12) |
| Auditor / compliance | Evidence must be reproducible and access-scoped, not screenshots; sampled evidence is weak | Time-bound auditor role, immutable evidence packs with snapshot IDs, control-test schedules, legal hold, hash-chained audit, export formats aligned to auditor requests; no claim of certification without audit |
| Regulator / policy | CRA/NIS2/DORA/SEC-style obligations include timelines and supply-chain attestations; rules change | Versioned compliance profiles with source dates, incident-report countdown templates, product trust portal, SBOM/VEX/CSAF exports; legal review required before claiming compliance |
| Privacy / DPO | Scan artifacts, logs, sensor metadata, and AI prompts can contain personal data; "immutable" conflicts with erasure requests | Data classification and minimization, redaction before storage/upload, retention and erasure design with auditable tombstones, sensor metadata-only default, DPIA template, no telemetry by default |
| Legal / ethics | Active scanning, detonation, malware samples, agent hooks, and third-party connectors each carry legal/abuse risk | Ownership proof, signed scope, abuse policy, safe-sample handling, license register, connector terms review, export-control sanity check, incident disclosure plan |
| Open-source maintainer | The people who fix the world's vulnerabilities are unpaid and often ignored; tooling that only files issues at them is hostile | Maintainer mode: private disclosure drafting, patch/CI help, priority view of own packages, no public shaming, signed advisory helper, opt-in maintainer contact routing |
| Procurement / enterprise buyer | Buyers need deployment model, data flow, support, upgrade path, security questionnaire answers, and exit strategy | Publish security whitepaper/data-flow/trust center, support policy, upgrade/rollback guarantees, export/backup formats, no-lock-in statement, questionnaire pack export |
| Economics / sustainability | Security budgets are finite and storage/compute costs grow; carbon matters | Show cost/effort per fix and scan cost per repo, retention cost estimator, efficient incremental scanning, no default full-history rescans, optional low-energy profile; measure and document |
| Accessibility / inclusion | Security tools often exclude non-experts and non-English teams; jargon and dense UI create errors | Plain-language findings with "what happened / why it matters / next action", keyboard/triage-first workflows, screen-reader checks, i18n/RTL, color-independent severity, guided mode for beginners |
| Education / research | Users do not know what to trust or how attacks work; researchers need reproducible corpora | Dated explainers (PQC, supply chain, email/DNS), in-product learning beside findings, public benchmark methodology and open test corpora, academic collaboration without gated marketing |
| Investigator / forensics | Incident timelines need correlation and chain of custody across repo, artifact, deployment, agent, and network | Unified timeline with evidence hashes, signed export bundles, custody metadata, retention/legal hold, offline verification tool; exact observation timestamps and source provenance |
| Community / ecosystem | Breadth is impossible alone; module authors, data partners, and translators decide long-term coverage | Signed module SDK, contribution templates, compatibility policy, registry review, community rule packs, documented deprecation policy, recognition and governance path |
| Reliability / chaos | Security tooling that fails open silently is worse than downtime | Explicit fail-open/fail-closed per surface, dead-letter/replay, idempotent ingest, lease fencing (existing), chaos drills, alerts on worker/feed/sensor silence (absence of data is a finding) |
| Business model / open source | Scope can outrun maintainers; commercial pressure can break the MIT core promise | Kill list and funding ADR, no feature held back from core, clear hosted/support boundary if any, bus-factor plan, public roadmap and release cadence |

### 21.1 Anti-patterns to refuse

- Dashboard sprawl and findings without an owner or next action.
- Security theater metrics (raw finding counts, invented risk scores, vanity
  "signals" counts) instead of outcome metrics.
- Fear-based marketing, especially around quantum computing or AI.
- Silent auto-blocking with no explainable evidence, override, or audit.
- Unbounded scanning or storage growth with no retention/cost model.
- Copying proprietary data/rules or violating feed licenses.
- Feature parity races that ignore Parcelot's sovereignty/evidence moat.
- Turning Parcelot into an EDR, NDR, full CNAPP, pentest service, or malware
  research lab.

### 21.2 Kill criteria (stop or cut a wedge)

A wedge is paused or cut when any of these holds and cannot be fixed in one
iteration:

- No measurable customer outcome after two releases, or benchmark shows no
  improvement over the simpler existing path.
- False-positive rate or alert noise exceeds the agreed trust budget with no
  clear tuning path.
- Security review finds an unfixable trust-boundary violation (e.g., module
  escape, scan-induced DoS, sensor privacy leak).
- License/legal review blocks the data source or capability.
- Maintenance cost (flaky tests, pinned engines, data sources) exceeds the
  value and cannot be isolated behind an optional module/connector.
- Scope requires becoming a different product (full pentest, endpoint agent,
  mass threat research).

### 21.3 Additional backlog ideas from these lenses (`H6-xx`)

- **H6-01 "Why this matters" plain-language finding mode** with guided next
  step and glossary links, measured with task success tests.
- **H6-02 Data retention cost estimator and carbon-aware scan scheduling**
  (nightly/incremental defaults, pause options).
- **H6-03 Maintainer mode** for open-source maintainers (private advisory
  drafting, patch guidance, opt-in contact routing).
- **H6-04 Security questionnaire pack generator** from live deployment/data-flow
  facts (no stale PDF answers).
- **H6-05 Incident countdown templates** for regulatory reporting (NIS2/CRA
  style) driven by case timelines, not legal advice.
- **H6-06 Alert-budget and suppression-quality dashboard** measuring action
  rate, dismiss reasons, and noise trends.
- **H6-07 Timestamped, verifiable observation exports** for forensic/incident
  review with offline verifier.
- **H6-08 Public research corpus and benchmark leaderboard** for parsers,
  signals, reachability, and scan safety, with reproducibility pack.
- **H6-09 "Parcelot Academy" offline docs/learning paths** tied to real
  findings and fixes.
- **H6-10 Red-team rotation plan for Parcelot itself** (release, registry,
  shield bypass, agent guard, sensor) with tracked findings and fixes.

---

## 22. Optional AI provider integration and grounded enhancement (Phase 32 deep dive)

Parcelot must stay fully deterministic and useful with zero AI configured. This
programme adds an **optional enhancement layer**, never a dependency: a user can
connect an AI provider with an API key, scope it to chosen projects and use
cases, set token/cost budgets, and turn it off at any time. Users who prefer
their coding agent over the CLI/MCP keep the exact same functionality; the AI
provider is just another optional endpoint connection.

### 22.1 Product principles

1. **Optional by default.** No provider configured = zero AI calls, zero extra
   egress, existing UI/CLI/API/MCP behavior unchanged. Every AI feature has a
   deterministic fallback.
2. **Enhancement, not truth.** Model output is stored separately as an
   AI-generated artifact with citations to real findings/evidence and an
   explicit label; it never overwrites raw evidence, severity, findings, VEX,
   policy verdicts, or audit records.
3. **User-chosen scope.** Enable per organization, project (all or selected),
   and use case; choose model per use case; disable any project instantly.
4. **Budgets are hard limits.** Token and cost budgets at org/project/use-case/
   period and per-request caps are enforced atomically before calls; alerts at
   soft thresholds; calls stop at hard limits even under concurrency.
5. **No hidden exfiltration.** Data leaves only when the operator connects a
   provider and enables a use case for that project; local/offline providers
   are supported; `PARCELOT_OFFLINE_MODE` blocks remote providers.
6. **Model output is untrusted.** Parse responses strictly, never execute tools
   from model text, require citations, reject invented identifiers, delimit
   untrusted repository/advisory/news text, and let humans approve every write.
7. **Two equivalent paths.** UI AI enhancement or CLI/MCP with the user's own
   coding agent; neither is required and neither silently replaces the other.

### 22.2 Provider connection model

- **Presets (predefined):** OpenAI, Anthropic, Google Gemini, Azure OpenAI,
  Mistral, Groq, OpenRouter, DeepSeek, xAI, Together, Fireworks, Ollama, LM
  Studio, llama.cpp server, and a generic OpenAI-compatible custom endpoint.
  Each preset declares protocol, default base URL, auth header style, local vs
  remote, docs link, and supported features (chat, model listing, streaming).
- **Protocols (adapters):** `openai-compatible` (`/chat/completions`),
  `anthropic` (`/messages`), `gemini` (`models/{model}:generateContent`),
  `azure-openai` (deployment path + `api-key` header), and local presets using
  the OpenAI-compatible adapter. Future protocols plug into the same interface.
- **Connection fields:** id, org, name, preset, protocol, base URL, default
  model, optional model override per use case, sealed API key (write-only,
  never returned to UI/CLI/MCP/logs), optional provider-specific headers
  (allowlist/validated; no credential echo), status, last successful test,
  last error, created/updated/rotated timestamps.
- **Validation:** base URL must be http(s) without userinfo/query/fragment;
  plain http allowed only for loopback/private hosts; SSRF/egress guard applies;
  `test connection` performs a tiny bounded request and reports redacted error.

### 22.3 Scope and use-case matrix

| Use case | What the AI improves | Inputs (minimized) | Output (separate artifact) | Writes? |
| --- | --- | --- | --- | --- |
| `triage_explanation` | Plain-language "what happened / why it matters / next action" beside findings | Finding facts, evidence grade, package/version, advisory IDs, reachability tier | Explanation + fix guidance with citations | Never |
| `pr_draft` | Better PR/issue description, grouping rationale, test/verification plan | Change metadata, lockfile diff summary, finding IDs, policy context | Draft text; human edits/approves before PR write | Preview only |
| `issue_draft` | Clear tracking issue with evidence and acceptance criteria | Same as PR plus owner/CODEOWNERS | Draft text | Preview only |
| `intel_analysis` | Summarize new advisories/news matched by explicit IDs; explain relevance | Watchtower items, explicit CVE/GHSA/CWE/package IDs, feed provenance | Cited brief; no unlinked findings created | Never auto-links |
| `codebase_context` | Summarize workspace/build layout to improve ownership and upgrade-risk explanations | Parsed manifests, workspace metadata, file paths (no secret files) | Context summary stored as AI artifact | Never |
| `remediation_plan` | Draft phased upgrade/test/rollback checklist for a campaign | Package update facts, upgrade confidence, CI outcomes | Plan draft with cited facts | Human approval only |
| `release_notes` | Draft customer-facing summary of fixes/evidence | Verified findings/change IDs | Draft text | Human approval only |

Default policy: all use cases off; each toggle names the data sent and provider
used. Org admins set budgets and allowed providers; project maintainers enable
projects within org policy. Per-user opt-out is always honored.

### 22.4 Usage, cost and budget model

- **Meter every call:** provider, model, protocol, project, use case, request
  id, prompt/completion/cached/reasoning tokens (when provider reports them,
  otherwise estimated and labeled), latency, status, retry count, pricing
  version, estimated/actual cost in micro-USD, cache hit flag.
- **Pricing registry:** versioned per provider/model input/output/cache prices
  with source/effective date; unknown model => cost unknown (token budget still
  enforced) unless the operator sets a custom price. Never invent a cost.
- **Budgets:** org/project/use-case daily/monthly token and cost caps, single
  request max tokens, soft alert thresholds (e.g. 80%), hard-stop mode
  (block calls and visibly mark "AI paused: budget reached"), periodic reset,
  admin override with audit. Atomic reservation + post-call reconciliation in
  PostgreSQL prevents concurrent overspend.
- **Protection:** request timeout, bounded retries/backoff, max input context
  bytes, response size cap, circuit breaker on provider errors, cache keyed by
  tenant+prompt version+inputs+model, and immediate kill switch.

### 22.5 Security, privacy and trust

- API keys sealed with `PARCELOT_SECRET_KEY`; write-only API; stdin/prompt for
  CLI; never returned by read APIs/MCP/logs/audit/errors; rotation and deletion
  audited; deleting a provider removes / invalidates cached outputs per policy.
- Data minimization: send only selected evidence/metadata, redact secrets and
  configured sensitive fields before provider calls; raw prompts not stored by
  default (hash+metadata only); optional local provider keeps data on-host;
  offline mode forbids remote provider endpoints.
- Prompt-injection resistance: repository/advisory/news contents are untrusted
  data in delimited blocks, not instructions; model cannot cause tool calls,
  writes, approvals, or policy changes; JSON responses validated against strict
  schemas; invented CVE/GHSA/package IDs rejected or flagged.
- Auditing: provider add/update/delete/test, policy/budget changes, every call
  metadata, budget block events, kill switch events.
- Quality/evals: golden prompts with citation accuracy, refusal on unknown IDs,
  injection-resistance, and cost/latency budgets run in CI; downgrade/fallback
  to deterministic text on failure; visible "AI unavailable" state.

### 22.6 Data model sketch (new migration after 0067)

- `ai_providers` (org, name, preset, protocol, base_url, default_model, sealed
  key, optional sealed headers, status, last_test_at, last_error, timestamps).
- `ai_project_policies` (org, project_id nullable for org default, enabled,
  allowed use cases/model overrides, budgets, updated_by, timestamps).
- `ai_budgets` (scope org/project/use_case, period day/month, token_limit,
  cost_micros_limit, alert_threshold, hard_stop, spent counters/reservations).
- `ai_usage` (append-only ledger: request_id, provider_id, project_id,
  use_case, model, tokens, cost_micros, pricing_version, latency_ms, status,
  cache_hit, created_at) and `ai_generation_artifacts` (input refs, prompt
  version, output text, citations, model, usage row, status, expires_at).
- `ai_calls_in_flight`/reservations or equivalent transactional counters for
  atomic budget enforcement.

### 22.7 Surfaces and UX

- **Settings -> AI providers:** preset picker, write-only key, base/model,
  test connection, status, rotate/delete; budget editor; usage/cost charts and
  hard-stop banner.
- **Project settings:** AI enabled toggle, use-case toggles, per-use-case model
  override, project budget; explicit "what data will be sent" summary.
- **Finding/PR/issue/watchtower views:** "Explain with AI" / "Draft PR text"
  buttons appear only when enabled and budget remains; output is labelled AI
  generated, citations link to real evidence, copy/apply is manual; deterministic
  text remains the default when disabled.
- **API/CLI/MCP:** provider CRUD/test (keys write-only), policy/budget CRUD,
  usage summary, preview generation; dangerous writes stay human-approved;
  read-only tokens read usage only; full CLI/MCP parity via generated coverage.
- **Connect page/docs:** explain the zero-provider coding-agent path (CLI/MCP)
  as equivalent, and the optional AI provider path with data/limit warnings.

### 22.8 Success criteria

- A fresh install with no provider configured passes all existing tests and
  behaves identically; no AI network call is possible unless explicitly enabled.
- A user can add a preset provider, test it, enable it for one project and one
  use case, set a small budget, generate a cited explanation/PR draft, see
  exact usage/cost, hit the hard stop, and turn it off again - all via UI,
  CLI, and MCP with audit.
- Adversarial tests prove secrets never leak to provider/API/logs, untrusted
  text cannot cause writes, invented IDs are rejected, and offline mode blocks
  remote providers.
- Budget concurrency test shows reservations cannot overspend a hard cap.
- Disabling AI or losing the provider leaves Parcelot fully functional.
