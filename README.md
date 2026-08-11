# Agent Shield

**Open security infrastructure for agentic AI.**

> Attack. Detect. Enforce. Trace. Prove.

Agent Shield is an open-source security framework for agentic AI systems,
built by [Skytells](https://skytells.ai). It is an extensible security
layer for agent identity, tool authorization, policy enforcement, MCP
security, prompt-injection detection, data protection, memory security,
red-teaming, evidence generation, and security benchmarking — not a
chatbot wrapper or a collection of prompt filters.

![Agent Shield](https://raw.githubusercontent.com/skytells-research/agent-shield/main/assets/agent-shield.jpg)


Agent Shield does not depend on an LLM making its own security decision.
The model may *request* an action; the security layer *decides* whether
that action is permitted — deterministically, independent of model
reasoning.

## Documentation

All in-depth documentation lives in the [project wiki](wiki/Home.md) (also
published to this repository's GitHub Wiki tab, see [Contributing](#contributing)).
This README is a table of contents.

| Page | What's there |
|---|---|
| [Home](wiki/Home.md) | Start here — overview and mantra. |
| [Architecture](wiki/Architecture.md) | Packages, data flow, determinism/fail-closed guarantees. |
| [Threat Model](wiki/Threat-Model.md) | Threats addressed, OWASP Top 10 for LLM Applications mapping, trust boundaries. |
| [Policy Guide](wiki/Policy-Guide.md) | Writing, validating, and reasoning about policy documents. |
| [CLI Reference](wiki/CLI-Reference.md) | Every `agent-shield` command with examples. |
| [MCP Security](wiki/MCP-Security.md) | Server trust registry and tool allowlisting. |
| [Detection Engine](wiki/Detection-Engine.md) | Prompt-injection detection, DLP, and memory security. |
| [Red Teaming and Benchmarking](wiki/Red-Teaming-and-Benchmarking.md) | Attack cases, the local attack runner, and benchmark reports. |
| [References](wiki/References.md) | Cited research informing the threat model and validation approach. |
| [FAQ](wiki/FAQ.md) | Common questions. |

## Quickstart

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

agent-shield init
agent-shield policy validate policies/example.yaml
```

See the [CLI Reference](wiki/CLI-Reference.md) and [Architecture](wiki/Architecture.md)
pages for full usage, including the tool-execution pipeline, MCP gateway,
detection engine, and framework integrations.

## Agent skill

[`skills/using-agent-shield/SKILL.md`](skills/using-agent-shield/SKILL.md)
gives AI coding agents ready-made, correct usage patterns for integrating
Agent Shield into a project.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security-sensitive changes require
tests covering authorization boundaries and failure modes — see
[CONTRIBUTING.md](CONTRIBUTING.md) and [wiki/Threat-Model.md](wiki/Threat-Model.md).

The GitHub Wiki tab is kept in sync with [`wiki/`](wiki/Home.md) by
`.github/workflows/wiki-sync.yml` (enable the Wiki feature once in repo
Settings for the sync to have somewhere to push to).

## Security

To report a vulnerability, see [SECURITY.md](SECURITY.md). Do not open a
public issue.

## License

Apache-2.0. See [LICENSE](LICENSE).

## Credits

Built by [Skytells](https://skytells.ai).
