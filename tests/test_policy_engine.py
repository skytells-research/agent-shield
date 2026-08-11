"""Tests for the deterministic policy engine."""

from __future__ import annotations

import pytest

from agent_shield.core.decision import Decision
from agent_shield.core.errors import PolicyError
from agent_shield.policy.engine import PolicyEngine
from agent_shield.policy.models import Policy


def test_first_matching_policy_wins() -> None:
    engine = PolicyEngine(
        [
            Policy(name="deny-secrets", action=Decision.DENY, data_classes=("secret",)),
            Policy(name="allow-all", action=Decision.ALLOW),
        ]
    )
    result = engine.evaluate({"data_classification": "secret"})
    assert result.decision == Decision.DENY
    assert result.policy_name == "deny-secrets"


def test_default_action_is_deny_when_nothing_matches() -> None:
    policy = Policy(name="allow-email", action=Decision.ALLOW, resource="email.send")
    engine = PolicyEngine([policy])
    result = engine.evaluate({"resource": "shell.exec"})
    assert result.decision == Decision.DENY
    assert result.policy_name is None


def test_default_action_is_configurable() -> None:
    engine = PolicyEngine([], default_action=Decision.AUDIT)
    result = engine.evaluate({"resource": "anything"})
    assert result.decision == Decision.AUDIT


def test_condition_not_in_operator() -> None:
    policy = Policy(
        name="deny-external-email",
        action=Decision.DENY,
        resource="email.send",
        conditions={"recipient_domain": {"not_in": ["internal.example"]}},
    )
    engine = PolicyEngine([policy], default_action=Decision.ALLOW)

    denied = engine.evaluate({"resource": "email.send", "recipient_domain": "evil.example"})
    assert denied.decision == Decision.DENY

    allowed = engine.evaluate({"resource": "email.send", "recipient_domain": "internal.example"})
    assert allowed.decision == Decision.ALLOW


def test_require_approval_for_destructive_tools() -> None:
    policy = Policy(
        name="require-approval-for-destructive-actions",
        action=Decision.REQUIRE_APPROVAL,
        tools=("shell.exec", "database.drop"),
    )
    engine = PolicyEngine([policy])
    result = engine.evaluate({"tool": "shell.exec"})
    assert result.decision == Decision.REQUIRE_APPROVAL


def test_unknown_operator_raises_policy_error() -> None:
    policy = Policy(
        name="bad-condition",
        action=Decision.DENY,
        conditions={"field": {"frobnicate": 1}},
    )
    engine = PolicyEngine([policy])
    with pytest.raises(PolicyError):
        engine.evaluate({"field": "x"})


def test_empty_policy_name_rejected() -> None:
    with pytest.raises(PolicyError):
        Policy(name="  ", action=Decision.DENY)


def test_data_classification_matches_single_value_context() -> None:
    policy = Policy(
        name="deny-secrets", action=Decision.DENY, data_classes=("credential", "secret")
    )
    engine = PolicyEngine([policy], default_action=Decision.ALLOW)
    result = engine.evaluate({"data_classification": "credential"})
    assert result.decision == Decision.DENY
