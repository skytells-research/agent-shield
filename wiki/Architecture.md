# Architecture

```
Agent
  |
  v
Security Context -> Identity -> Detection -> Policy -> Risk -> Decision -> Execution -> Evidence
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

See the repository's [ARCHITECTURE.md](https://github.com/skytells-research/agent-shield/blob/main/ARCHITECTURE.md)
for the full, authoritative breakdown of every package.

## Determinism and fail-closed defaults

- Policy evaluation is pure: same ordered policy list + same context =>
  same decision, every time. No network calls, no model calls.
- Default action is `deny` unless a policy document explicitly sets
  `default_action`.
- Unknown MCP servers and non-allowlisted tools are always denied.
- Untrusted memory cannot become an instruction without explicit,
  capability-gated promotion.
- Identity providers (`StaticIdentityProvider`, `JwtIdentityProvider`)
  fail closed on any invalid, expired, or malformed token.
