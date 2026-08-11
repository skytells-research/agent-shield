# Security Policy

Agent Shield is security infrastructure. We take vulnerability reports in
this project seriously.

## Reporting a Vulnerability

Do **not** open a public GitHub issue for security vulnerabilities.

Instead, report privately via GitHub's
[private security advisory workflow](https://github.com/skytells-research/agent-shield/security/advisories/new)
for this repository.

Please include:

- A description of the vulnerability and its impact.
- Steps to reproduce (a minimal, self-contained example is ideal).
- The affected version/commit.
- Any suggested remediation, if you have one.

## Scope

In scope:

- The `agent_shield` core library (identity, policy engine, tool
  interception pipeline, CLI, schemas).

Out of scope (for now, until implemented):

- Components not yet built — see
  [docs/IMPLEMENTATION_STATUS.md](docs/IMPLEMENTATION_STATUS.md). Do not
  report theoretical issues in unimplemented milestones (e.g. MCP gateway,
  detection engine, red-team runner); track those as regular issues instead.

## Disclosure

We will acknowledge reports, investigate, and aim to provide a fix or
mitigation before any public disclosure. Coordinated disclosure timelines
will be agreed upon with the reporter on a case-by-case basis.

## Known limitations

Agent Shield does not claim to prevent every attack. See
[THREAT_MODEL.md](THREAT_MODEL.md) for explicit scope and limitations of
the current implementation.
