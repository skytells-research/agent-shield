"""Load and validate Agent Shield policy documents from YAML.

Policy documents are validated against ``schemas/policy.schema.json`` before
being turned into engine objects, so malformed policy files fail loudly
instead of silently producing an unintended (and potentially insecure)
policy set.
"""

from __future__ import annotations

import json
from importlib import resources
from pathlib import Path
from typing import Any

import jsonschema
import yaml

from agent_shield.core.decision import Decision
from agent_shield.core.errors import PolicyError
from agent_shield.policy.engine import PolicyEngine
from agent_shield.policy.models import Policy


def _load_schema() -> dict[str, Any]:
    with (
        resources.files("agent_shield")
        .joinpath("schemas/policy.schema.json")
        .open("r", encoding="utf-8") as fh
    ):
        return dict(json.load(fh))


def validate_policy_document(document: dict[str, Any]) -> None:
    """Validate a parsed policy document against the JSON Schema contract.

    Raises:
        PolicyError: if the document does not conform to the schema.
    """
    schema = _load_schema()
    try:
        jsonschema.validate(instance=document, schema=schema)
    except jsonschema.ValidationError as exc:
        raise PolicyError(f"Invalid policy document: {exc.message}") from exc


def _policy_from_dict(raw: dict[str, Any]) -> Policy:
    tools = raw.get("tools")
    data_classes = raw.get("data_classes")
    return Policy(
        name=raw["name"],
        action=Decision(raw["action"]),
        resource=raw.get("resource"),
        tools=tuple(tools) if tools is not None else None,
        data_classes=tuple(data_classes) if data_classes is not None else None,
        conditions=raw.get("conditions", {}),
        description=raw.get("description"),
    )


def load_policy_engine(document: dict[str, Any]) -> PolicyEngine:
    """Build a :class:`PolicyEngine` from an already-parsed policy document."""
    validate_policy_document(document)

    default_action = Decision(document.get("default_action", Decision.DENY.value))
    policies = [_policy_from_dict(raw) for raw in document.get("policies", [])]

    names = [policy.name for policy in policies]
    if len(names) != len(set(names)):
        raise PolicyError("Policy names must be unique within a policy document")

    return PolicyEngine(policies, default_action=default_action)


def load_policy_engine_from_yaml(text: str) -> PolicyEngine:
    """Parse a YAML string into a validated :class:`PolicyEngine`."""
    try:
        document = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise PolicyError(f"Invalid YAML policy document: {exc}") from exc

    if not isinstance(document, dict):
        raise PolicyError("Policy document must be a YAML mapping at the top level")

    return load_policy_engine(document)


def load_policy_engine_from_file(path: str | Path) -> PolicyEngine:
    """Load and validate a policy document from a YAML file on disk."""
    file_path = Path(path)
    if not file_path.is_file():
        raise PolicyError(f"Policy file not found: {file_path}")
    return load_policy_engine_from_yaml(file_path.read_text(encoding="utf-8"))
