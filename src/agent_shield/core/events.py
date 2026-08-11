"""The Agent Shield security event model.

Every security-relevant occurrence (a tool request, a policy decision, a
detected attack, etc.) is represented as a :class:`SecurityEvent`. Events are
the atomic unit of Agent Shield's evidence system: structured, serializable,
and safe to log.

A security event must be able to answer: who, what, when, where, why, which
policy, which tool, which data, what decision, what happened.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from agent_shield.core.decision import Decision

# Metadata/argument keys that must never be emitted verbatim in an event.
# This is a defense-in-depth safety net, not a substitute for the full DLP
# classification system (a later milestone).
_SENSITIVE_KEY_MARKERS = (
    "password",
    "secret",
    "token",
    "api_key",
    "apikey",
    "credential",
    "private_key",
    "authorization",
    "access_key",
)

_REDACTED = "***REDACTED***"


def _looks_sensitive(key: str) -> bool:
    lowered = key.lower()
    return any(marker in lowered for marker in _SENSITIVE_KEY_MARKERS)


def redact(value: Any) -> Any:
    """Recursively redact dict keys that look like secrets.

    This is intentionally conservative: it errs toward over-redaction rather
    than risking secret leakage into logs, traces, or evidence.
    """
    if isinstance(value, dict):
        return {
            key: (_REDACTED if _looks_sensitive(str(key)) else redact(val))
            for key, val in value.items()
        }
    if isinstance(value, list):
        return [redact(item) for item in value]
    return value


@dataclass(frozen=True)
class SecurityEvent:
    """A structured, tamper-evident-friendly record of a security occurrence.

    Attributes:
        event_type: Machine-readable category, e.g. ``"tool.request"``,
            ``"policy.decision"``, ``"attack.detected"``.
        agent_id: Identifier of the agent involved.
        execution_id: Identifier of the specific execution/run.
        tenant_id: Tenant boundary the event occurred within.
        decision: The policy decision associated with this event, if any.
        tool: Tool name involved, if any.
        policy: Name of the policy that produced the decision, if any.
        risk_score: Optional numeric risk score (0-100) associated with the event.
        data_classification: Optional data classification involved (see DLP module).
        attack: Optional structured attack metadata (category/id) if this event
            relates to a detected or simulated attack.
        reason: Human-readable explanation of why the decision was made.
        evidence: List of supporting evidence fragments (already redacted).
        metadata: Free-form additional context. Values are redacted on serialization.
        event_id: Unique identifier for this event (auto-generated).
        timestamp: Timezone-aware creation timestamp (auto-generated, UTC).
    """

    event_type: str
    agent_id: str
    execution_id: str
    tenant_id: str
    decision: Decision | None = None
    tool: str | None = None
    policy: str | None = None
    risk_score: float | None = None
    data_classification: str | None = None
    attack: dict[str, Any] | None = None
    reason: str | None = None
    evidence: list[Any] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def __post_init__(self) -> None:
        if not self.event_type.strip():
            raise ValueError("SecurityEvent.event_type must be non-empty")
        if self.risk_score is not None and not (0 <= self.risk_score <= 100):
            raise ValueError("SecurityEvent.risk_score must be between 0 and 100")

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a plain, JSON-safe, secret-redacted dictionary."""
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp.isoformat(),
            "event_type": self.event_type,
            "agent_id": self.agent_id,
            "execution_id": self.execution_id,
            "tenant_id": self.tenant_id,
            "tool": self.tool,
            "policy": self.policy,
            "decision": self.decision.value if self.decision is not None else None,
            "risk_score": self.risk_score,
            "data_classification": self.data_classification,
            "attack": redact(self.attack) if self.attack is not None else None,
            "reason": self.reason,
            "evidence": redact(self.evidence),
            "metadata": redact(self.metadata),
        }

    def to_json(self) -> str:
        """Serialize to a single-line JSON string (JSONL-friendly)."""
        return json.dumps(self.to_dict(), sort_keys=True)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SecurityEvent:
        """Reconstruct a :class:`SecurityEvent` from its serialized ``to_dict()`` form.

        Note that metadata/evidence/attack fields are already redacted by
        the time they reach this constructor — this is intended for
        re-loading previously exported evidence (e.g. for `agent-shield
        report`), not for reconstructing the original, unredacted event.
        """
        decision = data.get("decision")
        return cls(
            event_type=data["event_type"],
            agent_id=data["agent_id"],
            execution_id=data["execution_id"],
            tenant_id=data["tenant_id"],
            decision=Decision(decision) if decision is not None else None,
            tool=data.get("tool"),
            policy=data.get("policy"),
            risk_score=data.get("risk_score"),
            data_classification=data.get("data_classification"),
            attack=data.get("attack"),
            reason=data.get("reason"),
            evidence=list(data.get("evidence", [])),
            metadata=dict(data.get("metadata", {})),
            event_id=data.get("event_id", str(uuid.uuid4())),
            timestamp=(
                datetime.fromisoformat(data["timestamp"])
                if data.get("timestamp")
                else datetime.now(timezone.utc)
            ),
        )
