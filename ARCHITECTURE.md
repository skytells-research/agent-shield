# Architecture

Agent Shield is open security infrastructure for agentic AI systems. This
document describes the current, implemented architecture as of v1.0.0.

## Core model

```
Agent
  |
  v
Security Context      (AgentIdentity)
  |
  v
Identity               (validity, expiry, capabilities, trust level)
  |
  v
Detection               (modular content/context detectors -> Findings)
  |
  v
Policy                  (deterministic, versionable rule evaluation)
  |
  v
Risk                    (preliminary scoring)
  |
  v
Decision                (allow | deny | require_approval | audit)
  |
  v
Execution               (only reached on allow/audit)
  |
  v
Evidence                (SecurityEvent -> JSON / JSONL / SARIF)
```

Agent Shield never lets a model make or override a security decision. The
model may request an action (a `ToolRequest`); the security layer decides
whether it is permitted, deterministically, independent of any LLM
reasoning.

## Packages

```
src/agent_shield/
├── core/           # Identity, canonical Decision enum, SecurityEvent, error hierarchy
├── identity/       # Workload-identity providers (Static, JWT) resolving tokens -> AgentIdentity
├── policy/         # Policy model, deterministic PolicyEngine, YAML loader + schema validation
├── tools/          # ToolRequest / ToolExecutionPipeline (the tool security boundary)
├── mcp/            # MCP server trust registry + security gateway
├── detection/      # Modular detector engine (rule / heuristic / model / contextual)
├── data/           # Data classification taxonomy + pattern-based DLP scanner
├── memory/         # Security-controlled agent memory (provenance, trust, promotion)
├── redteam/        # Structured, reproducible attack cases + local attack runner
├── evidence/       # JSON / JSONL / SARIF evidence export
├── benchmark/      # Security benchmark scoring, derived from real attack executions
├── integrations/   # Framework adapters (OpenAI-compatible, LangChain)
├── cli/            # `agent-shield` command line entry point
└── schemas/        # JSON Schema contracts for events, policies, attacks, evidence
```

### `core`

- `AgentIdentity` — first-class identity, decoupled from API keys
  (`agent_id`, `execution_id`, `tenant_id`, `principal`, `parent_agent`,
  `capabilities`, `trust_level`, `issued_at`, `expires_at`). Fails closed:
  construction rejects naive datetimes and inverted validity windows;
  `is_expired()` / `require_not_expired()` enforce expiry at use time.
- `Decision` — the canonical policy outcome enum (`allow`, `deny`,
  `require_approval`, `audit`), shared by the policy engine and the event
  model so there is exactly one definition of a decision in the system.
- `SecurityEvent` — the atomic, structured, serializable unit of evidence.
  `to_dict()`/`to_json()` redact metadata keys that look like secrets
  (`password`, `token`, `api_key`, `credential`, `private_key`, etc.).
  `from_dict()` reconstructs an event from previously exported evidence.

### `identity`

The concrete integration point for workload identity, per the
specification's requirement to "design for future workload identity
integrations": `AgentIdentity` itself never depends on how a caller was
authenticated; `IdentityProvider` resolves an opaque token into a
validated `AgentIdentity`, and always fails closed (`IdentityError`) on
any invalid, expired, or malformed token.

- `StaticIdentityProvider` — maps pre-issued tokens to fixed identities;
  suitable for local development and simple deployments.
- `JwtIdentityProvider` — resolves a signed JWT's claims into an
  `AgentIdentity`. This is the concrete hook for OAuth, SPIFFE/SPIRE, or
  cloud service-principal integrations, any of which can issue a JWT with
  the expected claims. Requires the optional `pyjwt` dependency
  (`pip install 'agent-shield[jwt]'`).

### `policy`

- `Policy` — a single named rule: `action`, and optional `resource`,
  `tools`, `data_classes`, and a `conditions` tree (`eq`, `not_eq`, `in`,
  `not_in`, `contains`, `gt`/`gte`/`lt`/`lte`, `exists`).
- `PolicyEngine` — deterministic, first-match-wins evaluation over an
  ordered policy list. If nothing matches, `default_action` applies
  (defaults to `deny` — fail closed).
- `policy/loader.py` — parses YAML with `yaml.safe_load` (never the unsafe
  `yaml.load`) and validates the parsed document against
  `schemas/policy.schema.json` before constructing an engine. Duplicate
  policy names are rejected.

### `tools`

- `ToolRequest` — a single agent-initiated tool call. Carries the
  identity, the tool name, arguments, and *structured* fields
  (`resource`, `destination`, `data_classification`) that policy evaluates
  against — never the raw, agent-controlled `arguments` blob directly.
- `ToolExecutionPipeline` — implements the security boundary:

  ```
  Identity -> Authorization -> Validation -> Risk -> Policy -> Execution -> Evidence
  ```

  Only `allow`/`audit` decisions reach the caller-supplied `executor`.
  Every outcome — including early failures — produces a `SecurityEvent`.

### `mcp`

Implements the boundary `Agent -> Agent Shield -> MCP Security Gateway ->
MCP Server -> Tool`:

- `McpServerIdentity` — trust and an explicit tool allowlist per server.
  An empty allowlist means no tools are reachable (fail closed).
- `McpServerRegistry` — an explicit allowlist of known servers; unknown
  servers are always denied.
- `McpSecurityGateway` — checks server trust and tool allowlisting, then
  delegates to `ToolExecutionPipeline`. Server-declared tool metadata
  (`McpToolDescriptor`) is never trusted for authorization on its own.

### `detection`

A modular `DetectionEngine` composed of independent, replaceable
detectors, each returning structured `Finding` objects (`detector`,
`category`, `severity`, `confidence`, `evidence`, `recommended_action`):

- `RuleDetector` — deterministic named regex rules (not one giant regex).
- `HeuristicDetector` — explainable directive-language heuristics.
- `ModelDetector` — adapter for an integrator-supplied classifier
  (`Callable[[str], tuple[float, str]]`); Agent Shield ships no bundled model.
- `ContextualDetector` — escalates findings when content originates from
  an untrusted/low-trust source (`context["source_trust"]`).

No detector claims perfect protection — see THREAT_MODEL.md.

### `data`

- `DataClassification` — `public` < `internal` < `confidential` <
  `sensitive` < `credential` < `secret`.
- `DlpScanner` — pattern-based scanner (AWS keys, generic API-key
  assignments, private-key headers, JWT-like tokens) returning match
  *spans*, not raw matched text, so callers can act on findings without
  the scanner itself leaking the sensitive value.

### `memory`

- `MemoryItem` — content with `source`, `trust`, `classification`,
  provenance (`created_by`), and optional expiry. Untrusted/low-trust
  content cannot be constructed directly as `is_instruction=True`.
- `MemoryStore` — write/read/delete, plus `promote_to_instruction()`,
  the *only* way memory can become an actionable instruction. Promotion
  requires a minimum trust level and a non-empty `approved_by` — it can
  never happen silently as a side effect of a read or write.

### `redteam`

- `AttackCase` — a structured, versioned, reproducible attack definition
  (id pattern `AS-XX-000`), matching `schemas/attack.schema.json`.
- `AttackRunner` — executes cases against an explicitly supplied, local
  `target` callable. Agent Shield does not implement or permit arbitrary
  third-party targeting.

### `evidence`

`to_json`, `to_jsonl`, and `to_sarif`/`to_sarif_json` convert
`SecurityEvent` lists into portable formats, including a minimal, valid
SARIF 2.1.0 document for integration with existing security tooling.

### `benchmark`

`BenchmarkRunner.score()` turns real `AttackResult` lists into a
`BenchmarkReport` (detection rate, prevention rate, critical/high
bypasses). Every number is derived from actual executions — never
fabricated or estimated.

### `integrations`

- `OpenAIToolAdapter` — routes OpenAI-compatible function calls through
  the tool pipeline. Fails closed on malformed JSON arguments or an
  unregistered tool. No dependency on the `openai` package. Because
  Azure AI/Microsoft Foundry, vLLM, and Ollama all expose an
  OpenAI-compatible function/tool-calling surface, this same adapter
  covers those platforms without a separate, redundant integration.
- `LangChainToolAdapter` — wraps any duck-typed `name`/`run(...)` tool
  object through the pipeline. No hard dependency on `langchain`.

Both adapters depend on `core`/`tools`, never the reverse, and introduce
no Skytells-specific dependency.

### `cli`

`agent-shield` (Click-based):

- `init` — scaffold a starter policy directory.
- `policy validate <file>` — validate a policy document.
- `trace <file>` — pretty-print JSON/JSONL security events.
- `attack <suite_dir> --policy <file>` — run a local attack suite in
  policy-simulation mode (content payloads go through the detection
  engine; tool payloads go through a policy-only tool pipeline).
- `benchmark <suite_dir> --policy <file>` — same execution, summarized as
  a `BenchmarkReport`.
- `report <event_file> --format {json,jsonl,sarif} [--output FILE]` —
  export previously recorded evidence.

## Vendor neutrality

Nothing in `core`, `policy`, `tools`, `mcp`, `detection`, `data`,
`memory`, `redteam`, `evidence`, or `benchmark` depends on Skytells
accounts, Skytells APIs, or any proprietary service. Framework
integrations live only in `integrations/`, and even those adapters have
no hard dependency on the frameworks they support (`openai`, `langchain`)
— they work via plain data shapes and duck typing.

## Determinism and fail-closed defaults

- Policy evaluation is pure: same ordered policy list + same context =>
  same decision, every time. No network calls, no model calls.
- Default action is `deny` unless a policy document explicitly sets
  `default_action`.
- Any failure during identity validation, authorization, or request
  validation short-circuits to `deny` and is still recorded as evidence.
- Unknown MCP servers and non-allowlisted tools are always denied.
- Untrusted memory cannot become an instruction without explicit,
  capability-gated promotion.
- Benchmark/attack results are always derived from real, local executions.
