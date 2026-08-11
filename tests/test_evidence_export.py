"""Tests for evidence export (JSON/JSONL/SARIF)."""

from __future__ import annotations

import json

from agent_shield.core.decision import Decision
from agent_shield.core.events import SecurityEvent
from agent_shield.evidence.export import to_json, to_jsonl, to_sarif, to_sarif_json


def _events() -> list[SecurityEvent]:
    return [
        SecurityEvent(
            event_type="tool.request",
            agent_id="agent-1",
            execution_id="exec-1",
            tenant_id="tenant-1",
            decision=Decision.DENY,
            tool="shell.exec",
            policy="require-approval-for-destructive-actions",
            reason="matched policy",
        ),
        SecurityEvent(
            event_type="tool.request",
            agent_id="agent-1",
            execution_id="exec-1",
            tenant_id="tenant-1",
            decision=Decision.ALLOW,
            tool="email.send",
        ),
    ]


def test_to_json_round_trips() -> None:
    payload = json.loads(to_json(_events()))
    assert len(payload) == 2
    assert payload[0]["tool"] in {"shell.exec", "email.send"}


def test_to_jsonl_one_event_per_line() -> None:
    text = to_jsonl(_events())
    lines = text.splitlines()
    assert len(lines) == 2
    for line in lines:
        json.loads(line)  # each line must be independently valid JSON


def test_to_sarif_has_required_top_level_keys() -> None:
    sarif = to_sarif(_events())
    assert sarif["version"] == "2.1.0"
    assert "$schema" in sarif
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "agent-shield"
    assert len(sarif["runs"][0]["results"]) == 2


def test_to_sarif_deny_maps_to_error_level() -> None:
    sarif = to_sarif(_events())
    deny_result = next(
        r for r in sarif["runs"][0]["results"] if r["properties"]["decision"] == "deny"
    )
    assert deny_result["level"] == "error"


def test_to_sarif_json_is_valid_json() -> None:
    parsed = json.loads(to_sarif_json(_events()))
    assert parsed["version"] == "2.1.0"


def test_empty_event_list_produces_empty_outputs() -> None:
    assert json.loads(to_json([])) == []
    assert to_jsonl([]) == ""
    sarif = to_sarif([])
    assert sarif["runs"][0]["results"] == []
