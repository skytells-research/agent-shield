# AGENTS.md

Instructions for AI coding agents (Copilot, Claude, etc.) working in this
repository. Human contributors should read [CONTRIBUTING.md](CONTRIBUTING.md)
instead.

## What this repository is

Agent Shield is security infrastructure for agentic AI, implementing:

```
Identity -> Authorization -> Validation -> Risk -> Policy -> Execution -> Evidence
```

This repository is built against an internal engineering specification and
an internal (read-only) research document. If you encounter files named
like a project specification or a research paper in the repo root, treat
the specification as authoritative for engineering decisions and treat the
research document as read-only context only — never edit it, never write
academic content, never generate benchmark results for it.

Current implementation status lives in
[docs/IMPLEMENTATION_STATUS.md](docs/IMPLEMENTATION_STATUS.md) and
[docs/EXECUTION_MATRIX.md](docs/EXECUTION_MATRIX.md). Read both before
starting work so you don't re-implement or contradict existing milestones.

## Setup

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Required validation before considering any change complete

Run all four; all four must pass:

```bash
ruff check .
ruff format --check .
mypy src/agent_shield
pytest -q
```

Do not report a task complete if any of these were not actually run, or if
any of them fail.

## Non-negotiable invariants

- **Fail closed.** `PolicyEngine.default_action` defaults to `deny`.
  Any new code path that can't determine authorization must deny, not allow.
- **Policy decisions are deterministic and independent of any LLM.** Never
  let a model call decide or override an `allow`/`deny`/`require_approval`/
  `audit` outcome.
- **Never trust agent-controlled input for authorization.** Capabilities
  live only on `AgentIdentity`. Policy-relevant facts (`resource`,
  `destination`, `data_classification`) must come from structured,
  integrator-set fields on `ToolRequest`, never parsed out of the raw
  `arguments` dict.
- **No unsafe deserialization.** Use `yaml.safe_load`, never `yaml.load`.
  Never use `pickle`, `eval`, `exec`, or `subprocess(shell=True)` on
  untrusted input.
- **Secrets never appear in evidence.** `SecurityEvent.to_dict()` redacts
  metadata keys that look like secrets (see `core/events.py::redact`).
  If you add a new field that might carry sensitive data, redact it too,
  and add a test proving it.
- **Vendor neutrality.** `core/`, `policy/`, and `tools/` must not import
  or depend on Skytells-specific services, accounts, or APIs. Vendor/
  framework integrations belong in a separate `integrations/` package.

## Testing standard

Every security-sensitive change needs tests for, at minimum: happy path,
invalid input, unauthorized/denied request, malformed request, a boundary
condition, and — where relevant — a bypass attempt (e.g. forged arguments,
expired identity, missing capability). See `tests/test_tool_interception.py`
for the reference pattern (e.g. `test_agent_cannot_bypass_policy_via_forged_arguments`).

Do not weaken or delete a security test to make it pass. If a test reveals
a real design flaw, fix the implementation.

## Making changes

1. Read the internal engineering specification and the two docs above to
   find the first incomplete
   milestone before adding new functionality.
2. Keep changes scoped to one milestone/feature.
3. Update `docs/IMPLEMENTATION_STATUS.md` and `docs/EXECUTION_MATRIX.md`
   when a milestone starts or completes.
4. Use conventional commits: `feat(policy): ...`, `fix(tools): ...`,
   `test(identity): ...`, `docs(architecture): ...`.
5. Never commit secrets, `.env` files, or credentials.

## Where things live

```
src/agent_shield/core/          identity, decision enum, security event model, errors
src/agent_shield/identity/      workload-identity providers (Static, JWT) resolving tokens -> AgentIdentity
src/agent_shield/policy/        policy model, deterministic engine, YAML loader + schema validation
src/agent_shield/tools/         ToolRequest / ToolExecutionPipeline (the tool security boundary)
src/agent_shield/mcp/           MCP server trust registry + security gateway
src/agent_shield/detection/     modular detector engine (rule/heuristic/model/contextual)
src/agent_shield/data/          data classification taxonomy + pattern-based DLP scanner
src/agent_shield/memory/        security-controlled agent memory
src/agent_shield/redteam/       attack case model, loader, and local attack runner
src/agent_shield/evidence/      JSON/JSONL/SARIF evidence export
src/agent_shield/benchmark/     benchmark scoring from real attack executions
src/agent_shield/integrations/  framework adapters (OpenAI-compatible, LangChain)
src/agent_shield/cli/           `agent-shield` CLI
src/agent_shield/schemas/       JSON Schema contracts (event, policy, attack, evidence)
tests/                          pytest suite, one file per module above
docs/                           IMPLEMENTATION_STATUS.md, EXECUTION_MATRIX.md
```
