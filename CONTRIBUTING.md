# Contributing to Agent Shield

Thank you for your interest in contributing to Agent Shield.

## Ground rules

- **Build the software, not research artifacts.** Contributions should
  target the actual codebase and its engineering specification, not
  academic content, papers, or publication materials.
- **Security-sensitive code requires tests.** Any change to `core`,
  `policy`, or `tools` must include tests covering: happy path, invalid
  input, unauthorized/denied requests, malformed input, boundary
  conditions, and failure behavior.
- **Fail closed.** Default behavior must be secure (deny, least privilege,
  explicit authorization). Do not silently fall back to permissive
  behavior.
- **No fabricated results.** Do not invent benchmark numbers, security
  guarantees, or detection accuracy claims.
- **Vendor neutrality.** Core functionality (`core`, `policy`, `tools`)
  must not depend on Skytells accounts, APIs, or any proprietary service.
  Vendor/framework integrations belong in a separate `integrations/`
  layer.

## Development setup

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Before opening a pull request

Run the full validation suite locally:

```bash
ruff check .
ruff format --check .
mypy src/agent_shield
pytest -q
```

All four must pass. CI enforces the same checks.

## Commit style

Use conventional, logical commits, e.g.:

```
feat(policy): add data-classification condition matching
fix(tools): deny expired identities before authorization check
test(policy): add boundary test for require_approval decisions
docs(architecture): document the tool interception pipeline
```

## Pull requests

- Keep changes scoped to a single milestone/feature where possible.
- Update `docs/IMPLEMENTATION_STATUS.md` and `docs/EXECUTION_MATRIX.md`
  when completing or starting a milestone.
- Describe the security implications of the change, if any.

## Reporting vulnerabilities

See [SECURITY.md](SECURITY.md) — do not open a public issue for security
vulnerabilities.
