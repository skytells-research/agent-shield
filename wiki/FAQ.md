# FAQ

**Does Agent Shield call an LLM to make security decisions?**
No. Policy evaluation is deterministic and independent of any model. The
model may request an action; Agent Shield's policy engine decides whether
it is permitted.

**Does Agent Shield sandbox tool execution?**
No. It decides *whether* an executor should run, not *how* it runs.
Sandboxing/isolation of the executor itself is the integrator's
responsibility.

**Can an agent bypass authorization by putting a capability or
destination inside tool arguments?**
No. Authorization is based on `AgentIdentity.capabilities` and
structured `ToolRequest` fields (`resource`, `destination`,
`data_classification`) set by the integrator — never parsed out of the
raw, agent-controlled `arguments` dict.

**What happens if no policy matches a request?**
The engine's `default_action` applies, which defaults to `deny` (fail
closed) unless a policy document explicitly sets a different default.

**Does the red-team engine attack real, third-party systems?**
No. `AttackRunner` only executes against a local, explicitly supplied
`target` callable. There is no bundled network attack client.

**Is the OWASP mapping in the threat model a certification?**
No. It documents intent and relevant components; it has not been
independently audited. See [Threat Model](Threat-Model) for full
limitations.

**Where do I report a security vulnerability?**
See [SECURITY.md](https://github.com/skytells-research/agent-shield/blob/main/SECURITY.md) —
do not open a public issue.
