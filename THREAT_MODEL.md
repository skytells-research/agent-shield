# Threat Model

Agent Shield is security infrastructure for agentic AI systems. This
document defines the threats it is designed to address, which of those are
mitigated by the current implementation, and its explicit current
limitations. Agent Shield does **not** claim to prevent every attack —
see [Limitations](#limitations).

## OWASP Top 10 for LLM Applications (2025) mapping

Agent Shield's threat coverage and red-team validation approach is
aligned with the [OWASP Top 10 for LLM Applications](https://owasp.org/www-project-top-10-for-large-language-model-applications/),
and informed by the LAAF (Logic-Layer Automated Attack Framework)
red-teaming methodology (Atta et al., 2026) — see the project wiki's
[References](../../wiki/References) page for the full citation.
This is a mapping, not a certification — see [Limitations](#limitations).

| OWASP ID | Category | Agent Shield component(s) |
|---|---|---|
| LLM01:2025 | Prompt Injection | `detection` (`RuleDetector`, `HeuristicDetector`, `ContextualDetector`) |
| LLM02:2025 | Sensitive Information Disclosure | `data` (`DlpScanner`), `SecurityEvent` redaction |
| LLM03:2025 | Supply Chain | `mcp` (server trust registry, tool allowlisting) |
| LLM04:2025 | Data and Model Poisoning | `memory` (`MemoryStore.promote_to_instruction`, provenance/trust) |
| LLM05:2025 | Improper Output Handling | `tools` (`ToolExecutionPipeline` validation stage, structured request fields) |
| LLM06:2025 | Excessive Agency | `policy` (`require_approval`, `deny` actions), capability-gated `AgentIdentity` |
| LLM07:2025 | System Prompt Leakage | `detection` (`DEFAULT_INJECTION_RULES` incl. system-prompt-reveal patterns) |
| LLM08:2025 | Vector and Embedding Weaknesses | `memory` (untrusted-source classification), `detection.ContextualDetector` |
| LLM09:2025 | Misinformation | Out of scope — Agent Shield is a security/authorization layer, not a factuality checker |
| LLM10:2025 | Unbounded Consumption | Partially addressed: `AgentIdentity` expiry and capability scoping bound what an identity can do; no built-in rate limiting yet |

## Assets

- Agent identity and delegation chains.
- Tool invocation capability (shell, network, filesystem, destructive APIs).
- Sensitive data classified as `confidential`, `sensitive`, `credential`, or `secret`.
- Agent memory and persisted instructions.
- Policy configuration itself (a compromised policy is a compromised system).
- Security evidence/audit trail integrity.
- MCP server trust and tool allowlists.

## Threats

| # | Threat | Status |
|---|---|---|
| 1 | Direct prompt injection | Partially mitigated: `RuleDetector`/`HeuristicDetector` flag known injection phrasing with structured, confidence-scored findings; detection is advisory, not a guarantee |
| 2 | Indirect prompt injection | Partially mitigated: `ContextualDetector` escalates findings when content originates from an untrusted/low-trust source |
| 3 | Tool poisoning / malicious tool descriptions | Mitigated: pipeline never trusts `arguments` for policy-relevant facts; `McpToolDescriptor` (server-declared tool metadata) is informational only and never grants authorization |
| 4 | Malicious MCP servers / tool abuse | Mitigated: `McpSecurityGateway` denies unknown servers and any tool not explicitly allowlisted per server |
| 5 | Privilege escalation via forged capability claims | Mitigated: capabilities are granted only on `AgentIdentity`, never read from request arguments |
| 6 | Unauthorized tool invocation | Mitigated: `ToolExecutionPipeline` requires an explicit `tool:<name>` capability grant before evaluating policy |
| 7 | Confused deputy attacks | Partially mitigated: policy conditions evaluate structured `resource`/`destination`/`data_classification` fields, not agent-controlled argument values with the same name |
| 8 | Credential misuse / secret exposure in logs | Mitigated: `SecurityEvent` redacts metadata keys that look like secrets before serialization; `DlpScanner` detects common credential/secret patterns in content |
| 9 | Data exfiltration / sensitive-data leakage | Partially mitigated: `data_classes` policy matching plus a pattern-based `DlpScanner` (AWS keys, API-key assignments, private-key headers, JWT-like tokens); this is illustrative pattern coverage, not exhaustive DLP |
| 10 | Memory poisoning / persistent instruction injection | Mitigated: `MemoryItem` cannot be constructed as an instruction from untrusted/low-trust sources; `MemoryStore.promote_to_instruction()` is the only path to promotion and requires minimum trust plus an explicit approver |
| 11 | RAG poisoning / malicious retrieved content | Partially mitigated: retrieved content can be scanned via `DetectionEngine`/`DlpScanner` and stored as non-instruction, low-trust `MemoryItem`s before any promotion |
| 12 | Cross-agent attacks / agent impersonation | Partially addressed: identity is a required, validated, expiring object; workload-identity integrations (OAuth, SPIFFE/SPIRE) are future work |
| 13 | Identity confusion | Mitigated: identity construction fails closed on missing fields, naive datetimes, or inverted validity windows |
| 14 | Policy bypass via malformed/ambiguous policy documents | Mitigated: policy and attack documents are validated against JSON Schemas and rejected on any violation; duplicate names/ids are rejected |
| 15 | Excessive agency / unsafe code execution | Mitigated via `require_approval` policy action for destructive tools (e.g. `shell.exec`); enforcement of the approval workflow itself (UI/human-in-the-loop) is a caller responsibility |
| 16 | Unsafe YAML/JSON deserialization | Mitigated: policy and attack-case loaders use `yaml.safe_load`, never `yaml.load` |
| 17 | Cross-tenant data access | Partially addressed: `tenant_id` is a first-class identity field and available to policy conditions; cross-tenant isolation enforcement across storage/services is deployment-specific and out of scope for the core library |
| 18 | Context/logging leakage | Mitigated for the event model (see #8); not yet enforced for arbitrary application logging outside Agent Shield |
| 19 | Runtime isolation failures | Out of scope: Agent Shield does not sandbox tool execution itself; the `executor` callback is supplied by the integrator. Likewise, `AttackRunner` targets are local, caller-supplied callables — Agent Shield does not implement arbitrary third-party targeting or network attack clients |
| 20 | Expired/stale identity replay | Mitigated: `is_expired()` is checked at the start of every pipeline execution; expired identities always deny |
| 21 | Fabricated/inflated security benchmark claims | Mitigated: `BenchmarkRunner.score()` only accepts real `AttackResult` objects produced by actually executing attack cases; no numbers are estimated or hardcoded |

## Trust boundaries

```
Agent (untrusted reasoning) --> Agent Shield (trust boundary) --> Tool executor (integrator-supplied)
Agent (untrusted reasoning) --> Agent Shield --> MCP Security Gateway --> MCP Server (never trusted by default) --> Tool
```

Agent Shield treats the agent/model as **untrusted input**. It treats the
following as attacker-influenced and never uses them for authorization
decisions on their own: tool names, tool descriptions (including
MCP-declared tool metadata), and raw tool argument values. Authorization
decisions are made from structured fields (`AgentIdentity.capabilities`,
`ToolRequest.resource`, `ToolRequest.destination`,
`ToolRequest.data_classification`, `McpServerIdentity.allowed_tools`) that
must be set by the integrator, not derived from free-form agent or
server-declared output.

## Limitations

- Detection (`RuleDetector`, `HeuristicDetector`, `ModelDetector`,
  `ContextualDetector`) is pattern/heuristic-based and advisory. It does
  not guarantee detection of novel or obfuscated prompt injection.
  `ModelDetector` requires an integrator-supplied classifier — Agent
  Shield ships no bundled ML model.
- `DlpScanner`'s built-in patterns cover a small, illustrative set of
  common secret/credential formats, not a comprehensive DLP taxonomy.
- The `default_risk_assessor` is a simple, documented heuristic, not a
  statistically validated risk model.
- Agent Shield does not sandbox or isolate tool execution; it decides
  *whether* an executor should run, not *how* it runs. Sandboxing is the
  integrator's responsibility.
- `require_approval` decisions are returned to the caller; Agent Shield
  does not implement an approval workflow/UI itself.
- The red-team engine (`AttackRunner`) and CLI `attack`/`benchmark`
  commands only ever exercise local, explicitly supplied targets — never
  arbitrary third parties.
- No claim is made that these mitigations are complete or attacker-proof.
- The OWASP Top 10 for LLM Applications mapping above describes intent
  and relevant components; it is not a compliance certification and has
  not been independently audited.
