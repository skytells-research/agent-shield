"""Tests for the security event model."""

from __future__ import annotations

import json

import pytest

from agent_shield.core.decision import Decision
from agent_shield.core.events import SecurityEvent, redact


def test_event_happy_path_serializes() -> None:
    event = SecurityEvent(
        event_type="tool.request",
        agent_id="agent-1",
        execution_id="exec-1",
        tenant_id="tenant-1",
        decision=Decision.ALLOW,
        tool="email.send",
        policy="allow-internal-email",
        risk_score=12.5,
    )
    payload = event.to_dict()
    assert payload["decision"] == "allow"
    assert payload["tool"] == "email.send"
    assert json.loads(event.to_json()) == payload


def test_empty_event_type_rejected() -> None:
    with pytest.raises(ValueError):
        SecurityEvent(
            event_type="   ",
            agent_id="agent-1",
            execution_id="exec-1",
            tenant_id="tenant-1",
        )


@pytest.mark.parametrize("bad_score", [-1, 101, 1000])
def test_out_of_range_risk_score_rejected(bad_score: float) -> None:
    with pytest.raises(ValueError):
        SecurityEvent(
            event_type="tool.request",
            agent_id="agent-1",
            execution_id="exec-1",
            tenant_id="tenant-1",
            risk_score=bad_score,
        )


def test_secret_like_keys_are_redacted_in_metadata() -> None:
    event = SecurityEvent(
        event_type="tool.request",
        agent_id="agent-1",
        execution_id="exec-1",
        tenant_id="tenant-1",
        metadata={"api_key": "sk-super-secret", "note": "safe"},
    )
    payload = event.to_dict()
    assert payload["metadata"]["api_key"] == "***REDACTED***"
    assert payload["metadata"]["note"] == "safe"


def test_redact_handles_nested_structures() -> None:
    nested = {"outer": {"password": "hunter2", "list": [{"token": "abc"}, "plain"]}}
    redacted = redact(nested)
    assert redacted["outer"]["password"] == "***REDACTED***"
    assert redacted["outer"]["list"][0]["token"] == "***REDACTED***"
    assert redacted["outer"]["list"][1] == "plain"


def test_event_ids_are_unique() -> None:
    event_a = SecurityEvent(
        event_type="tool.request", agent_id="a", execution_id="e", tenant_id="t"
    )
    event_b = SecurityEvent(
        event_type="tool.request", agent_id="a", execution_id="e", tenant_id="t"
    )
    assert event_a.event_id != event_b.event_id


def test_from_dict_round_trips_to_dict() -> None:
    original = SecurityEvent(
        event_type="tool.request",
        agent_id="agent-1",
        execution_id="exec-1",
        tenant_id="tenant-1",
        decision=Decision.DENY,
        tool="shell.exec",
        policy="require-approval",
        risk_score=42.0,
        reason="matched policy",
    )
    restored = SecurityEvent.from_dict(original.to_dict())
    assert restored.to_dict() == original.to_dict()
