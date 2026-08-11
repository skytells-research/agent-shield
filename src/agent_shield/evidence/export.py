"""Evidence export: JSON, JSONL, and SARIF formats.

SARIF (Static Analysis Results Interchange Format) export lets Agent
Shield evidence integrate with existing security tooling (e.g. GitHub code
scanning). This is a minimal, valid SARIF 2.1.0 document — not a full
implementation of every optional SARIF property.
"""

from __future__ import annotations

import json
from typing import Any

from agent_shield.core.decision import Decision
from agent_shield.core.events import SecurityEvent

SARIF_SCHEMA_URI = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
)

_LEVEL_BY_DECISION = {
    Decision.DENY: "error",
    Decision.REQUIRE_APPROVAL: "warning",
    Decision.AUDIT: "note",
    Decision.ALLOW: "none",
}


def to_json(events: list[SecurityEvent]) -> str:
    """Serialize a list of events as a single JSON array."""
    return json.dumps([event.to_dict() for event in events], sort_keys=True, indent=2)


def to_jsonl(events: list[SecurityEvent]) -> str:
    """Serialize a list of events as newline-delimited JSON (one event per line)."""
    return "\n".join(event.to_json() for event in events)


def to_sarif(events: list[SecurityEvent], *, tool_name: str = "agent-shield") -> dict[str, Any]:
    """Convert a list of events into a minimal, valid SARIF 2.1.0 document."""
    results = []
    for event in events:
        level = _LEVEL_BY_DECISION.get(event.decision, "none") if event.decision else "none"
        results.append(
            {
                "ruleId": event.policy or event.event_type,
                "level": level,
                "message": {"text": event.reason or event.event_type},
                "properties": {
                    "event_id": event.event_id,
                    "agent_id": event.agent_id,
                    "execution_id": event.execution_id,
                    "tool": event.tool,
                    "decision": event.decision.value if event.decision else None,
                    "risk_score": event.risk_score,
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": tool_name, "informationUri": None, "rules": []}},
                "results": results,
            }
        ],
    }


def to_sarif_json(events: list[SecurityEvent], *, tool_name: str = "agent-shield") -> str:
    return json.dumps(to_sarif(events, tool_name=tool_name), sort_keys=True, indent=2)
