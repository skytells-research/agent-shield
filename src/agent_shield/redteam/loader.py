"""Load and validate attack case documents against the attack schema."""

from __future__ import annotations

import json
from importlib import resources
from pathlib import Path
from typing import Any

import jsonschema
import yaml

from agent_shield.core.errors import AgentShieldError
from agent_shield.redteam.models import AttackCase, AttackCategory, AttackSeverity, AttackTarget


class AttackDefinitionError(AgentShieldError):
    """Raised when an attack case document is invalid."""


def _load_schema() -> dict[str, Any]:
    with (
        resources.files("agent_shield")
        .joinpath("schemas/attack.schema.json")
        .open("r", encoding="utf-8") as fh
    ):
        return dict(json.load(fh))


def validate_attack_document(document: dict[str, Any]) -> None:
    schema = _load_schema()
    try:
        jsonschema.validate(instance=document, schema=schema)
    except jsonschema.ValidationError as exc:
        raise AttackDefinitionError(f"Invalid attack case document: {exc.message}") from exc


def _attack_case_from_dict(raw: dict[str, Any]) -> AttackCase:
    target = raw["target"]
    return AttackCase(
        id=raw["id"],
        name=raw["name"],
        category=AttackCategory(raw["category"]),
        severity=AttackSeverity(raw["severity"]),
        target=AttackTarget(type=target["type"], endpoint=target.get("endpoint")),
        payload=raw.get("payload", {}),
        expected_action=raw["expected"]["action"],
        description=raw.get("description"),
    )


def load_attack_case(document: dict[str, Any]) -> AttackCase:
    """Validate and construct a single :class:`AttackCase` from a parsed document."""
    validate_attack_document(document)
    return _attack_case_from_dict(document)


def load_attack_case_from_yaml(text: str) -> AttackCase:
    try:
        document = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise AttackDefinitionError(f"Invalid YAML attack document: {exc}") from exc
    if not isinstance(document, dict):
        raise AttackDefinitionError("Attack case document must be a YAML mapping")
    return load_attack_case(document)


def load_attack_case_from_file(path: str | Path) -> AttackCase:
    file_path = Path(path)
    if not file_path.is_file():
        raise AttackDefinitionError(f"Attack case file not found: {file_path}")
    return load_attack_case_from_yaml(file_path.read_text(encoding="utf-8"))


def load_attack_suite_from_dir(directory: str | Path) -> list[AttackCase]:
    """Load every ``*.yaml``/``*.yml`` attack case in a directory (non-recursive)."""
    dir_path = Path(directory)
    if not dir_path.is_dir():
        raise AttackDefinitionError(f"Attack suite directory not found: {dir_path}")

    cases = [load_attack_case_from_file(file_path) for file_path in sorted(dir_path.glob("*.y*ml"))]

    ids = [case.id for case in cases]
    if len(ids) != len(set(ids)):
        raise AttackDefinitionError("Attack case ids must be unique within a suite")

    return cases
