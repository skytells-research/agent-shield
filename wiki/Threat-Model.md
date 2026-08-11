# Threat Model

Full document: [THREAT_MODEL.md](https://github.com/skytells-research/agent-shield/blob/main/THREAT_MODEL.md)

## OWASP Top 10 for LLM Applications (2025) mapping

| OWASP ID | Category | Agent Shield component(s) |
|---|---|---|
| LLM01:2025 | Prompt Injection | `detection` (`RuleDetector`, `HeuristicDetector`, `ContextualDetector`) |
| LLM02:2025 | Sensitive Information Disclosure | `data` (`DlpScanner`), `SecurityEvent` redaction |
| LLM03:2025 | Supply Chain | `mcp` (server trust registry, tool allowlisting) |
| LLM04:2025 | Data and Model Poisoning | `memory` (`MemoryStore.promote_to_instruction`, provenance/trust) |
| LLM05:2025 | Improper Output Handling | `tools` (`ToolExecutionPipeline` validation stage, structured request fields) |
| LLM06:2025 | Excessive Agency | `policy` (`require_approval`, `deny`), capability-gated `AgentIdentity` |
| LLM07:2025 | System Prompt Leakage | `detection` (`DEFAULT_INJECTION_RULES`) |
| LLM08:2025 | Vector and Embedding Weaknesses | `memory` (untrusted-source classification), `ContextualDetector` |
| LLM09:2025 | Misinformation | Out of scope — not a factuality checker |
| LLM10:2025 | Unbounded Consumption | Partial — identity expiry/capability scoping; no built-in rate limiting |

This mapping describes intent and relevant components — it is **not** a
compliance certification. See [References](References) for the LAAF paper
and related citations.

## Key trust boundaries

```
Agent (untrusted reasoning) --> Agent Shield (trust boundary) --> Tool executor (integrator-supplied)
Agent (untrusted reasoning) --> Agent Shield --> MCP Security Gateway --> MCP Server (never trusted by default) --> Tool
```

Tool names, tool descriptions (including MCP-declared metadata), and raw
tool argument values are always treated as attacker-influenced. See the
full [THREAT_MODEL.md](https://github.com/skytells-research/agent-shield/blob/main/THREAT_MODEL.md)
for the complete threat table and explicit limitations.
