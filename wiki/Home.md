# Agent Shield Wiki

**Open security infrastructure for agentic AI.**

Agent Shield secures the full agent execution lifecycle — identity,
authorization, tools, MCP, memory, data, detection, and evidence — without
depending on any single LLM provider or agent framework.

## Start here

- [Architecture](Architecture) — components, data flow, packages.
- [Threat Model](Threat-Model) — threats addressed, OWASP mapping, limitations.
- [Policy Guide](Policy-Guide) — writing and validating policy documents.
- [CLI Reference](CLI-Reference) — every `agent-shield` command.
- [MCP Security](MCP-Security) — server trust and tool allowlisting.
- [Detection Engine](Detection-Engine) — modular prompt-injection detection.
- [Red Teaming and Benchmarking](Red-Teaming-and-Benchmarking) — attack cases and reports.
- [FAQ](FAQ) — common questions.

## Quick links

- [README](https://github.com/skytells-research/agent-shield#readme)
- [Implementation status](https://github.com/skytells-research/agent-shield/blob/main/docs/IMPLEMENTATION_STATUS.md)
- [Execution matrix](https://github.com/skytells-research/agent-shield/blob/main/docs/EXECUTION_MATRIX.md)
- [Security policy](https://github.com/skytells-research/agent-shield/blob/main/SECURITY.md)

## Mantra

> Attack. Detect. Enforce. Trace. Prove.

Agent Shield never lets a model make or override a security decision. The
model may *request* an action; the security layer *decides* whether it is
permitted — deterministically, independent of model reasoning.
