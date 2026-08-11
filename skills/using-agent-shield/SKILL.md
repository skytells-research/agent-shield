---
name: using-agent-shield
description: Use when a user wants to add security controls (identity, policy enforcement, tool authorization, MCP security, prompt-injection detection, data protection, memory security, red-teaming, or evidence/audit trails) to an agentic AI system, or asks how to integrate the "agent-shield" Python package/CLI into their agent, MCP server, or LangChain/OpenAI-compatible application.
---

# Using Agent Shield

Agent Shield (`pip install agent-shield`, package `agent_shield`) is open
security infrastructure for agentic AI: identity, policy enforcement, tool
authorization, MCP security, prompt-injection detection, data protection,
memory security, red-teaming, and evidence generation. It never lets an
LLM make or override a security decision — the model requests an action;
Agent Shield's deterministic policy engine decides whether it's allowed.

Use this skill whenever a user wants to add authorization/guardrails
around tool calls, MCP servers, or agent memory, or wants to validate
their agent against attack cases.

## Core pattern: securing a tool call

Every protected tool call goes through this sequence. Do not skip steps
or call the executor directly — this is the entire point of the library.

```python
from datetime import datetime, timedelta, timezone

from agent_shield.core.identity import AgentIdentity, TrustLevel
from agent_shield.policy.loader import load_policy_engine_from_file
from agent_shield.tools.interception import ToolExecutionPipeline, ToolRequest

now = datetime.now(timezone.utc)
identity = AgentIdentity(
    agent_id="agent-1",
    execution_id="exec-1",
    tenant_id="acme-corp",
    principal="user@example.com",
    capabilities=frozenset({"tool:email.send"}),  # explicit grant, never inferred
    trust_level=TrustLevel.MEDIUM,
    issued_at=now,
    expires_at=now + timedelta(hours=1),
)

engine = load_policy_engine_from_file("policies/example.yaml")
pipeline = ToolExecutionPipeline(engine)

request = ToolRequest(
    tool_name="email.send",
    arguments={"to": "user@internal.example"},  # raw, agent-controlled — never trust for auth
    identity=identity,
    resource="email.send",  # structured, integrator-set — used for policy
    destination="internal.example",  # structured, integrator-set — used for policy
)


def send_email(req: ToolRequest) -> str:
    return f"sent to {req.arguments['to']}"


result = pipeline.execute(request, executor=send_email)
# result.decision is one of: allow, deny, require_approval, audit
# result.event is a SecurityEvent — always produced, even on denial.
```

Critical rule: never derive `resource`/`destination`/`data_classification`
by parsing the agent-controlled `arguments` dict. Set them explicitly from
values the integrator controls, or the agent can forge authorization
context.

## Writing a policy document

Policies are YAML, validated against a JSON Schema, evaluated in order
(first match wins), fail closed (`default_action: deny` by default):

```yaml
default_action: deny
policies:
  - name: deny-external-email
    action: deny            # allow | deny | require_approval | audit
    resource: email.send
    conditions:
      recipient_domain:
        not_in: [internal.example]
  - name: require-approval-for-destructive-actions
    action: require_approval
    tools: [shell.exec, database.drop]
```

Validate with `agent-shield policy validate policies/example.yaml`.

## Securing an MCP server call

```python
from agent_shield.mcp import McpSecurityGateway, McpServerIdentity, McpServerRegistry
from agent_shield.core.identity import TrustLevel

registry = McpServerRegistry()
registry.register(
    McpServerIdentity(
        server_id="internal-search",
        name="Internal Search",
        trust_level=TrustLevel.HIGH,
        allowed_tools=frozenset({"search.query"}),  # empty set = no tools reachable
    )
)
gateway = McpSecurityGateway(registry, pipeline)
result = gateway.execute(
    server_id="internal-search",
    tool_name="search.query",
    arguments={"q": "hello"},
    identity=identity,
    executor=lambda req: "results",
)
```

Unregistered servers and non-allowlisted tools are always denied.

## Detecting prompt injection / scanning for secrets

```python
from agent_shield.detection import (
    DEFAULT_INJECTION_RULES,
    DetectionEngine,
    HeuristicDetector,
    RuleDetector,
)
from agent_shield.data import DlpScanner

engine = DetectionEngine([RuleDetector(DEFAULT_INJECTION_RULES), HeuristicDetector()])
findings = engine.scan(untrusted_text)  # returns severity/confidence-scored Findings, advisory only

scanner = DlpScanner()
matches = scanner.scan(untrusted_text)  # returns match spans, never raw sensitive values
```

## Storing agent memory safely

```python
from agent_shield.memory import MemoryItem, MemoryStore
from agent_shield.core.identity import TrustLevel

store = MemoryStore()
item = MemoryItem(content=retrieved_text, source="web.search", trust=TrustLevel.LOW)
store.write(item)  # cannot be an instruction — untrusted content is never auto-privileged

# Only path to becoming an actionable instruction, requires trust + approver:
store.promote_to_instruction(item.memory_id, approved_by="reviewer-1")
```

## Framework integrations

- `agent_shield.integrations.OpenAIToolAdapter` — for OpenAI-compatible
  function calling (also covers Azure AI/Foundry, vLLM, Ollama, which
  expose the same interface).
- `agent_shield.integrations.LangChainToolAdapter` — wraps any duck-typed
  `name`/`run(...)` tool (no hard `langchain` dependency).

## Red-teaming and evidence

```bash
agent-shield attack examples/attacks --policy policies/example.yaml
agent-shield benchmark examples/attacks --policy policies/example.yaml
agent-shield report events.jsonl --format sarif --output report.sarif.json
```

`AttackRunner` only ever targets a local, explicitly supplied callable —
never a live third-party system. Benchmark numbers are always derived
from real executions, never estimated.

## Where to look for more detail

- `ARCHITECTURE.md` — full package/data-flow breakdown.
- `THREAT_MODEL.md` — threats addressed, OWASP Top 10 for LLM Applications
  mapping, and explicit limitations.
- `docs/IMPLEMENTATION_STATUS.md` — exactly what is implemented vs. not.
- The project wiki (`wiki/Home.md` or the repository's GitHub Wiki tab).

## Common mistakes to avoid

- Don't call a tool executor directly — always go through
  `ToolExecutionPipeline.execute()` / `McpSecurityGateway.execute()`.
- Don't derive policy-relevant facts from the agent-controlled
  `arguments` dict.
- Don't treat retrieved/untrusted content as an instruction without an
  explicit, approved `promote_to_instruction()` call.
- Don't assume `require_approval` is enforced automatically — the caller
  must implement the approval workflow.
- Don't claim OWASP compliance from the mapping table — it documents
  intent and components, not an audit result.
