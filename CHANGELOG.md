# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.0.0] 

Initial public release.

### Added

- `agent_shield.identity` package: `StaticIdentityProvider` and
  `JwtIdentityProvider` — the concrete workload-identity integration
  point (OAuth/SPIFFE-SPIRE/cloud service-principal tokens), both failing
  closed on invalid/expired/malformed tokens. Optional `pyjwt` dependency
  (`pip install 'agent-shield[jwt]'`).
- OWASP Top 10 for LLM Applications (2025) mapping in `THREAT_MODEL.md`,
  informed by the LAAF (Logic-Layer Automated Attack Framework)
  red-teaming methodology (Atta et al., 2026) — see `wiki/References.md`.
- `wiki/` — GitHub-Wiki-ready documentation pages (Home, Architecture,
  Threat Model, Policy Guide, CLI Reference, MCP Security, Detection
  Engine, Red Teaming & Benchmarking, References, FAQ) plus
  `.github/workflows/wiki-sync.yml` to publish them to the repository's
  GitHub Wiki.
- `skills/using-agent-shield/SKILL.md` — a usage skill so AI coding
  agents can correctly integrate Agent Shield into a project.
- Documented that `OpenAIToolAdapter` also covers Azure AI/Microsoft
  Foundry, vLLM, and Ollama (all OpenAI-compatible function-calling
  surfaces), removing the need for separate, redundant adapters.
- 9 additional tests (130 total) covering identity-provider happy paths,
  unknown/expired tokens, bad JWT signatures, missing claims, and invalid
  trust levels.

### Added — Milestone 1: Foundation

- Core security event model (`agent_shield.core.events.SecurityEvent`) with
  secret redaction on serialization.
- Canonical `Decision` enum (`allow`, `deny`, `require_approval`, `audit`).
- First-class `AgentIdentity` model, decoupled from API keys, with
  fail-closed validation (timezone-aware timestamps, non-inverted validity
  windows) and expiry/capability checks.
- Deterministic `PolicyEngine` with first-match-wins evaluation, a
  condition DSL (`eq`, `not_eq`, `in`, `not_in`, `contains`, comparisons,
  `exists`), and a fail-closed default (`deny`).
- YAML policy loader with JSON Schema validation (`yaml.safe_load` only)
  and duplicate-name rejection.
- `ToolExecutionPipeline`: identity -> authorization -> validation -> risk
  -> policy -> execution -> evidence, with a minimal, documented risk
  heuristic.
- `agent-shield` CLI: `init`, `policy validate`, `trace`.
- JSON Schema contracts for events, policies, attacks (Milestone 4
  design contract), and evidence (Milestone 5 design contract).
- Repository documentation: `ARCHITECTURE.md`, `THREAT_MODEL.md`,
  `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`.
- CI (GitHub Actions): ruff lint/format, mypy strict, pytest, CLI smoke test.
- 52 unit/integration tests covering happy paths, invalid input, denied
  authorization, malformed requests, boundary conditions, and bypass
  attempts.
- `AGENTS.md` — operating instructions for AI coding agents working in
  this repository (setup, validation commands, non-negotiable security
  invariants, testing standard).
- README project banner image.

### Added — Milestones 2–7

- **MCP security gateway** (`agent_shield.mcp`): `McpServerRegistry`
  (explicit server allowlist, unknown servers denied) and
  `McpSecurityGateway` (server trust + per-server tool allowlisting ahead
  of the tool pipeline).
- **Detection engine** (`agent_shield.detection`): modular
  `DetectionEngine` with `RuleDetector`, `HeuristicDetector`,
  `ModelDetector` (pluggable classifier), and `ContextualDetector`
  (trust-aware escalation), returning structured `Finding` results.
- **Data classification / DLP** (`agent_shield.data`): `DataClassification`
  taxonomy and pattern-based `DlpScanner` (AWS keys, API-key assignments,
  private-key headers, JWT-like tokens) that returns match spans, never
  raw sensitive values.
- **Memory security** (`agent_shield.memory`): `MemoryItem`/`MemoryStore`
  with provenance, trust, expiry, and a gated `promote_to_instruction()`
  as the only path from untrusted content to an actionable instruction.
- **Red-team engine** (`agent_shield.redteam`): schema-validated
  `AttackCase`, `load_attack_suite_from_dir`, and `AttackRunner` executing
  only against local, explicitly supplied targets. Three example attack
  cases under `examples/attacks/`.
- **Evidence export** (`agent_shield.evidence`): `to_json`, `to_jsonl`,
  and `to_sarif`/`to_sarif_json` (minimal valid SARIF 2.1.0).
- **Benchmark scoring** (`agent_shield.benchmark`): `BenchmarkRunner.score()`
  producing a `BenchmarkReport` (detection/prevention rate, critical/high
  bypasses) derived only from real attack executions.
- **Framework integrations** (`agent_shield.integrations`):
  `OpenAIToolAdapter` (fails closed on malformed JSON/unregistered tools)
  and `LangChainToolAdapter` (duck-typed, no hard dependency on
  `langchain`).
- **CLI**: new `attack`, `benchmark`, and `report` commands.
- `SecurityEvent.from_dict()` for reconstructing events from exported
  evidence.
- 69 additional tests (121 total), including MCP allowlist bypass
  attempts, untrusted-memory-promotion rejection, malformed attack/JSON
  handling, and adapter capability-denial cases.
