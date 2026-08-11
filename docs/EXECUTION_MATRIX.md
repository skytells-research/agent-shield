# Execution Matrix

Tracks engineering requirements only. Status values:
`TODO`, `IN PROGRESS`, `DONE`.

| Component | Requirement | Implementation | Tests | Documentation | Status |
|---|---|---|---|---|---|
| Core | Security Event Model | `core/events.py` | `tests/test_events.py` | ARCHITECTURE.md | DONE |
| Core | Decision Model | `core/decision.py` | `tests/test_policy_engine.py` | ARCHITECTURE.md | DONE |
| Identity | Agent Identity | `core/identity.py` | `tests/test_identity.py` | ARCHITECTURE.md | DONE |
| Identity | Workload Identity Providers (Static, JWT/OAuth-style) | `identity/providers.py` | `tests/test_identity_providers.py` | ARCHITECTURE.md | DONE |
| Policy | Policy Engine | `policy/engine.py`, `policy/models.py` | `tests/test_policy_engine.py` | ARCHITECTURE.md | DONE |
| Policy | Policy Loader / Schema Validation | `policy/loader.py`, `schemas/policy.schema.json` | `tests/test_policy_loader.py` | ARCHITECTURE.md | DONE |
| Tools | Tool Interception Pipeline | `tools/interception.py` | `tests/test_tool_interception.py` | ARCHITECTURE.md | DONE |
| Tools | Preliminary Risk Heuristic | `tools/interception.py::default_risk_assessor` | `tests/test_tool_interception.py` | ARCHITECTURE.md, THREAT_MODEL.md | PARTIAL |
| CLI | CLI (`init`, `policy validate`, `trace`, `attack`, `benchmark`, `report`) | `cli/main.py` | `tests/test_cli.py` | README.md, ARCHITECTURE.md | DONE |
| Evidence | Event Schema Contract | `schemas/event.schema.json` | `tests/test_events.py` (shape) | ARCHITECTURE.md | DONE |
| Evidence | Evidence Export (JSON/JSONL/SARIF) | `evidence/export.py` | `tests/test_evidence_export.py` | ARCHITECTURE.md | DONE |
| MCP | MCP Gateway | `mcp/gateway.py` | `tests/test_mcp_gateway.py` | ARCHITECTURE.md, THREAT_MODEL.md | DONE |
| MCP | Server/Tool Allowlisting | `mcp/models.py::McpServerIdentity`, `McpServerRegistry` | `tests/test_mcp_gateway.py` | ARCHITECTURE.md | DONE |
| Detection | Injection Detection Engine | `detection/engine.py`, `detection/detectors.py` | `tests/test_detection.py` | ARCHITECTURE.md, THREAT_MODEL.md | DONE |
| Detection | Tool Poisoning Detector | `mcp/models.py::McpToolDescriptor` (informational-only) + policy/MCP allowlisting | `tests/test_mcp_gateway.py` | THREAT_MODEL.md | PARTIAL |
| Memory | Memory Security | `memory/models.py`, `memory/store.py` | `tests/test_memory.py` | ARCHITECTURE.md | DONE |
| Data | Data Classification / DLP | `data/classification.py`, `data/dlp.py` | `tests/test_dlp.py` | ARCHITECTURE.md, THREAT_MODEL.md | DONE (illustrative pattern set, see limitations) |
| Risk | Full Risk Engine (weighted, configurable) | pending (preliminary heuristic only) | pending | THREAT_MODEL.md (limitations) | TODO |
| Red Team | Attack Engine | `redteam/models.py`, `redteam/loader.py`, `redteam/runner.py` | `tests/test_redteam.py` | ARCHITECTURE.md | DONE |
| Red Team | Attack Schema Contract | `schemas/attack.schema.json` | `tests/test_redteam.py` | ARCHITECTURE.md | DONE |
| Benchmark | Benchmark Runner | `benchmark/runner.py` | `tests/test_benchmark.py` | ARCHITECTURE.md | DONE |
| Integrations | OpenAI-compatible Adapter (also covers Azure AI/Microsoft Foundry, vLLM, Ollama) | `integrations/openai_compatible.py` | `tests/test_integrations.py` | ARCHITECTURE.md | DONE |
| Integrations | LangChain Adapter | `integrations/langchain.py` | `tests/test_integrations.py` | ARCHITECTURE.md | DONE |
| Integrations | SPIFFE/SPIRE Workload API client | pending | pending | pending | TODO |
| Repo | CI / Lint / Type Check / Pre-commit | `.github/workflows/ci.yml`, `.pre-commit-config.yaml`, `pyproject.toml` | CI runs pytest/ruff/mypy | CONTRIBUTING.md | DONE |
| Repo | Repository Quality Docs | README, LICENSE, SECURITY, CONTRIBUTING, CODE_OF_CONDUCT, CHANGELOG, ARCHITECTURE, THREAT_MODEL, AGENTS.md | n/a | n/a | DONE |
| Repo | OWASP Top 10 for LLM Applications Mapping | THREAT_MODEL.md mapping table | n/a | README.md, THREAT_MODEL.md | DONE |
| Repo | GitHub Wiki | `wiki/` pages + sync workflow | n/a | wiki/Home.md | DONE |
| Repo | Agent Skill for Users | `skills/using-agent-shield/SKILL.md` | n/a | n/a | DONE |

## Notes

- "PARTIAL" means a real, tested subset exists but the full requirement
  is not yet met — see
  [docs/IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md) for specifics.
- Rows are added/expanded as new milestones begin.
