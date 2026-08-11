# CLI Reference

## `agent-shield init`

Scaffold a starter policy directory.

```bash
agent-shield init [--path DIR] [--force]
```

## `agent-shield policy validate`

Validate a policy YAML document against the policy schema.

```bash
agent-shield policy validate policies/example.yaml
```

## `agent-shield trace`

Pretty-print security events from a JSON or JSONL evidence file.

```bash
agent-shield trace events.jsonl
```

## `agent-shield attack`

Run a local attack suite against a policy document, in policy-simulation
mode. Content-bearing payloads run through the default detection engine;
tool-bearing payloads run through a policy-only tool pipeline. Never
targets a live agent or third party.

```bash
agent-shield attack examples/attacks --policy policies/example.yaml
```

Exit code is non-zero if any attack case's actual outcome did not match
its expected outcome.

## `agent-shield benchmark`

Same execution as `attack`, summarized as a reproducible
`BenchmarkReport` (detection rate, prevention rate, critical/high
bypasses). All numbers are derived from real, local executions.

```bash
agent-shield benchmark examples/attacks --policy policies/example.yaml
```

## `agent-shield report`

Export previously recorded security events as JSON, JSONL, or SARIF.

```bash
agent-shield report events.jsonl --format sarif --output report.sarif.json
```
