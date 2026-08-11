# Implementation Status

Engineering-only status. Do not include paper/publication progress here.

## Current State

v1.0.0: Milestones 1–7 are implemented, tested, and documented — identity,
policy engine, tool interception, MCP security gateway, modular detection
engine, data classification/DLP, memory security, red-team engine,
evidence export (JSON/JSONL/SARIF), benchmark scoring, and framework
integrations (OpenAI-compatible, LangChain). All pass `pytest`,
`ruff check`, `ruff format --check`, and `mypy --strict`.

## Implemented

- **Core**: `AgentIdentity` (fail-closed validation, expiry, capabilities,
  trust ordering), `Decision` enum, `SecurityEvent` (secret-redacting,
  JSON/JSONL serializable, `from_dict` round-trip).
- **Identity providers**: `StaticIdentityProvider` and `JwtIdentityProvider`
  (workload-identity integration point for OAuth/SPIFFE-SPIRE/cloud
  service-principal tokens; optional `pyjwt` dependency), both fail
  closed on invalid/expired/malformed tokens.
- **Policy**: `Policy`/`evaluate_conditions` condition DSL, deterministic
  `PolicyEngine` (fail-closed default), YAML loader with JSON Schema
  validation and duplicate-name rejection.
- **Tools**: `ToolExecutionPipeline` — identity -> authorization ->
  validation -> risk -> policy -> execution -> evidence.
- **MCP**: `McpServerRegistry` (explicit allowlist, unknown servers
  denied) and `McpSecurityGateway` (server trust + tool allowlisting
  ahead of the tool pipeline).
- **Detection**: `DetectionEngine` with `RuleDetector`,
  `HeuristicDetector`, `ModelDetector` (pluggable classifier),
  `ContextualDetector` (trust-aware escalation); structured `Finding`
  results.
- **Data/DLP**: `DataClassification` taxonomy and pattern-based
  `DlpScanner` (AWS keys, API-key assignments, private-key headers,
  JWT-like tokens), returning match spans rather than raw values.
- **Memory**: `MemoryItem`/`MemoryStore` with provenance, trust, expiry,
  and gated `promote_to_instruction()`.
- **Red team**: `AttackCase` (schema-validated), `load_attack_suite_from_dir`,
  `AttackRunner` (local/controlled targets only), 3 example attack cases.
- **Evidence**: `to_json`, `to_jsonl`, `to_sarif`/`to_sarif_json` (minimal
  valid SARIF 2.1.0).
- **Benchmark**: `BenchmarkRunner.score()` -> `BenchmarkReport` (detection
  rate, prevention rate, critical/high bypasses), derived only from real
  `AttackResult`s.
- **Integrations**: `OpenAIToolAdapter` (fails closed on malformed JSON /
  unregistered tools; also covers Azure AI/Microsoft Foundry, vLLM, and
  Ollama, which expose OpenAI-compatible function calling),
  `LangChainToolAdapter` (duck-typed, no hard dependency).
- **CLI**: `init`, `policy validate`, `trace`, `attack`, `benchmark`,
  `report` (JSON/JSONL/SARIF export).
- JSON Schema contracts: `event`, `policy`, `attack`, `evidence`.
- OWASP Top 10 for LLM Applications (2025) mapping in THREAT_MODEL.md.
- Repository documentation: README, ARCHITECTURE, THREAT_MODEL, SECURITY,
  CONTRIBUTING, CODE_OF_CONDUCT, CHANGELOG, LICENSE, AGENTS.md.
- CI (GitHub Actions): lint, format check, strict type check, tests, CLI
  smoke test, across Python 3.10–3.12. Pre-commit hooks configured.
- 130 tests covering happy paths, invalid input, unauthorized/denied
  requests, malformed requests, boundary conditions, executor/target
  failures, and bypass attempts (forged arguments, forged capabilities,
  unallowlisted MCP tools, untrusted-source memory promotion, forged JWT
  signatures/claims).

## Partially Implemented

- **Risk Engine**: `default_risk_assessor` is a minimal, documented
  heuristic (trust level, sensitive data, external destination). A full,
  configurable, weighted risk model is not yet built.
- **Detection**: pattern/heuristic-based; no bundled ML model.
  `ModelDetector` requires an integrator-supplied classifier.
- **DLP**: a small, illustrative set of built-in patterns, not a
  comprehensive data-loss-prevention taxonomy.
- **CLI `attack`/`benchmark`**: operate in "policy-simulation mode" —
  they evaluate structured attack payloads against a policy document
  using Agent Shield's own pipeline/detectors, not a live third-party
  agent. This keeps red-teaming local and controlled, per the engineering
  invariants.
- **Approval workflow**: `require_approval` decisions are returned to the
  caller; no built-in human-in-the-loop UI/workflow orchestration.

## Missing

- Concrete SPIFFE/SPIRE and cloud-service-principal client integrations
  (the `IdentityProvider` abstraction and a JWT-based implementation
  exist; a ready-made SPIFFE/SPIRE Workload API client is not included).
- Structured tracing/observability integration (e.g. OpenTelemetry)
  beyond `SecurityEvent`.
- A distributed/persistent evidence store (current evidence is in-memory
  objects plus file-based export via the CLI).

## Blocked

None currently.

## Known Technical Debt

- `ToolExecutionPipeline`'s capability check assumes a single
  `tool:<name>` capability naming convention.
- CLI `attack`/`benchmark` policy-simulation mode is a reasonable but
  simplified stand-in for exercising a live agent; integrators wanting to
  red-team an actual agent should use `AttackRunner` directly with their
  own `target` callable.
- `attack.schema.json` and `evidence.schema.json` were originally
  documented as forward-looking design contracts; both are now backed by
  real, tested code (`redteam/loader.py`, `evidence/export.py`).

## Current Milestone

v1.0.0 — Foundation through framework integrations plus workload-identity
providers (Milestones 1–7 + identity providers). Complete.

## Next Milestone

A ready-made SPIFFE/SPIRE Workload API client, structured
tracing/observability integration (OpenTelemetry), and performance/
production hardening (see the engineering execution matrix for tracked
rows).
