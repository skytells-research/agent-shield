# Policy Guide

Policies are YAML documents validated against `schemas/policy.schema.json`
before use. Evaluation is deterministic and independent of any LLM:
policies are checked in order, first match wins; if nothing matches,
`default_action` applies (defaults to `deny` — fail closed).

## Minimal example

```yaml
default_action: deny

policies:
  - name: deny-external-email
    action: deny
    resource: email.send
    conditions:
      recipient_domain:
        not_in:
          - internal.example

  - name: protect-secrets
    action: deny
    data_classes:
      - credential
      - secret
      - private_key

  - name: require-approval-for-destructive-actions
    action: require_approval
    tools:
      - shell.exec
      - database.drop
      - cloud.delete
```

## Fields

- `name` (required) — unique rule identifier.
- `action` (required) — one of `allow`, `deny`, `require_approval`, `audit`.
- `resource` (optional) — exact-match resource identifier.
- `tools` (optional) — list of tool names this rule applies to.
- `data_classes` (optional) — list of data classifications this rule applies to.
- `conditions` (optional) — a condition tree, see below.

## Condition operators

Each condition key names a context field; its value is either a scalar
(shorthand for `eq`) or a mapping of operator to expected value:

`eq`, `not_eq`, `in`, `not_in`, `contains`, `gt`, `gte`, `lt`, `lte`, `exists`.

## Validating a policy document

```bash
agent-shield policy validate policies/example.yaml
```

Invalid documents (bad schema, unknown action, duplicate names) are
rejected with a clear error and a non-zero exit code — never silently
accepted.
