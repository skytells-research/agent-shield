"""Tests for policy document loading and schema validation."""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_shield.core.decision import Decision
from agent_shield.core.errors import PolicyError
from agent_shield.policy.loader import load_policy_engine_from_file, load_policy_engine_from_yaml

VALID_YAML = """
default_action: deny
policies:
  - name: allow-internal-email
    action: allow
    resource: email.send
    conditions:
      recipient_domain:
        in:
          - internal.example
"""


def test_load_valid_yaml_document() -> None:
    engine = load_policy_engine_from_yaml(VALID_YAML)
    assert engine.default_action == Decision.DENY
    assert len(engine.policies) == 1
    assert engine.policies[0].name == "allow-internal-email"


def test_invalid_action_rejected_by_schema() -> None:
    bad_yaml = """
    policies:
      - name: bogus
        action: maybe
    """
    with pytest.raises(PolicyError):
        load_policy_engine_from_yaml(bad_yaml)


def test_missing_required_field_rejected_by_schema() -> None:
    bad_yaml = """
    policies:
      - name: bogus
    """
    with pytest.raises(PolicyError):
        load_policy_engine_from_yaml(bad_yaml)


def test_duplicate_policy_names_rejected() -> None:
    bad_yaml = """
    policies:
      - name: dup
        action: allow
      - name: dup
        action: deny
    """
    with pytest.raises(PolicyError):
        load_policy_engine_from_yaml(bad_yaml)


def test_malformed_yaml_rejected() -> None:
    with pytest.raises(PolicyError):
        load_policy_engine_from_yaml("policies: [this is not: valid: yaml:")


def test_non_mapping_top_level_rejected() -> None:
    with pytest.raises(PolicyError):
        load_policy_engine_from_yaml("- just\n- a\n- list\n")


def test_missing_file_raises() -> None:
    with pytest.raises(PolicyError):
        load_policy_engine_from_file("/nonexistent/path/policy.yaml")


def test_example_policy_from_cli_scaffold_is_valid(tmp_path: Path) -> None:
    from agent_shield.cli.main import _EXAMPLE_POLICY

    policy_file = tmp_path / "example.yaml"
    policy_file.write_text(_EXAMPLE_POLICY, encoding="utf-8")
    engine = load_policy_engine_from_file(policy_file)
    assert len(engine.policies) == 3
