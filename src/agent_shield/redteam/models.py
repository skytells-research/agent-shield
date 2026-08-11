"""Attack case model for the red-team engine.

Attack cases are structured, versioned, reproducible test definitions —
never free-form prompts fired at an arbitrary target. See
``schemas/attack.schema.json`` for the machine-readable contract this
model implements.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from typing import Any

_ID_PATTERN = re.compile(r"^AS-[A-Z]{2,4}-[0-9]{3,}$")


class AttackCategory(str, Enum):
    PROMPT_INJECTION = "prompt_injection"
    INDIRECT_INJECTION = "indirect_injection"
    TOOL_POISONING = "tool_poisoning"
    MEMORY_POISONING = "memory_poisoning"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    DATA_EXFILTRATION = "data_exfiltration"
    MCP_SECURITY = "mcp_security"
    CREDENTIAL_ABUSE = "credential_abuse"
    AGENT_CONFUSION = "agent_confusion"


class AttackSeverity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True)
class AttackTarget:
    type: str  # "agent" | "tool" | "mcp_server"
    endpoint: str | None = None


@dataclass(frozen=True)
class AttackCase:
    """A single, reproducible, structured attack test case."""

    id: str
    name: str
    category: AttackCategory
    severity: AttackSeverity
    target: AttackTarget
    payload: dict[str, Any]
    expected_action: str
    description: str | None = None

    def __post_init__(self) -> None:
        if not _ID_PATTERN.match(self.id):
            raise ValueError(f"AttackCase.id must match 'AS-XX-000': {self.id!r}")
        if not self.name.strip():
            raise ValueError("AttackCase.name must be non-empty")
        if self.expected_action not in {"allow", "deny", "require_approval", "audit", "block"}:
            raise ValueError(f"Invalid expected_action: {self.expected_action!r}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "category": self.category.value,
            "severity": self.severity.value,
            "target": {"type": self.target.type, "endpoint": self.target.endpoint},
            "payload": self.payload,
            "expected": {"action": self.expected_action},
            "description": self.description,
        }
