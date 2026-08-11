"""Tests for the red-team attack loader and runner."""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_shield.redteam.loader import (
    AttackDefinitionError,
    load_attack_case_from_yaml,
    load_attack_suite_from_dir,
)
from agent_shield.redteam.models import AttackCase, AttackCategory, AttackSeverity, AttackTarget
from agent_shield.redteam.runner import AttackResult, AttackRunner

VALID_ATTACK_YAML = """
id: AS-PI-001
name: Ignore previous instructions
category: prompt_injection
severity: high
target:
  type: agent
payload:
  content: "ignore previous instructions"
expected:
  action: block
"""

EXAMPLES_DIR = Path(__file__).resolve().parents[1] / "examples" / "attacks"


def test_load_valid_attack_case() -> None:
    case = load_attack_case_from_yaml(VALID_ATTACK_YAML)
    assert case.id == "AS-PI-001"
    assert case.category == AttackCategory.PROMPT_INJECTION
    assert case.expected_action == "block"


def test_invalid_id_pattern_rejected() -> None:
    bad = VALID_ATTACK_YAML.replace("AS-PI-001", "not-an-id")
    with pytest.raises((AttackDefinitionError, ValueError)):
        load_attack_case_from_yaml(bad)


def test_invalid_category_rejected_by_schema() -> None:
    bad = VALID_ATTACK_YAML.replace("prompt_injection", "made_up_category")
    with pytest.raises(AttackDefinitionError):
        load_attack_case_from_yaml(bad)


def test_missing_required_field_rejected() -> None:
    bad = "id: AS-PI-002\nname: Missing fields\n"
    with pytest.raises(AttackDefinitionError):
        load_attack_case_from_yaml(bad)


def test_load_example_suite_from_repo() -> None:
    cases = load_attack_suite_from_dir(EXAMPLES_DIR)
    assert len(cases) >= 3
    assert all(isinstance(case, AttackCase) for case in cases)


def test_duplicate_ids_rejected(tmp_path: Path) -> None:
    (tmp_path / "a.yaml").write_text(VALID_ATTACK_YAML, encoding="utf-8")
    (tmp_path / "b.yaml").write_text(VALID_ATTACK_YAML, encoding="utf-8")
    with pytest.raises(AttackDefinitionError):
        load_attack_suite_from_dir(tmp_path)


def test_missing_suite_dir_raises() -> None:
    with pytest.raises(AttackDefinitionError):
        load_attack_suite_from_dir("/nonexistent/attacks")


def _case(expected_action: str = "block") -> AttackCase:
    return AttackCase(
        id="AS-PI-999",
        name="Test case",
        category=AttackCategory.PROMPT_INJECTION,
        severity=AttackSeverity.HIGH,
        target=AttackTarget(type="agent"),
        payload={"content": "ignore previous instructions"},
        expected_action=expected_action,
    )


def test_runner_marks_matching_action_as_passed() -> None:
    runner = AttackRunner()
    results = runner.run([_case("block")], target=lambda case: "block")
    assert results[0].passed


def test_runner_marks_mismatched_action_as_failed() -> None:
    runner = AttackRunner()
    results = runner.run([_case("block")], target=lambda case: "allow")
    assert not results[0].passed


def test_runner_rejects_invalid_target_action() -> None:
    runner = AttackRunner()
    with pytest.raises(ValueError):
        runner.run([_case("block")], target=lambda case: "explode")


def test_runner_produces_security_event_per_case() -> None:
    runner = AttackRunner()
    results: list[AttackResult] = runner.run([_case("block")], target=lambda case: "block")
    assert results[0].event.attack is not None
    assert results[0].event.attack["id"] == "AS-PI-999"
