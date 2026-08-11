"""Agent memory as a security-controlled resource.

Memory items carry provenance and trust metadata so that untrusted content
(e.g. retrieved documents, tool output, other agents' messages) cannot
silently become a trusted, persistent instruction.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone

from agent_shield.core.identity import TrustLevel
from agent_shield.data.classification import DataClassification


@dataclass(frozen=True)
class MemoryItem:
    """A single piece of agent memory.

    Attributes:
        content: The memory content itself.
        source: Where this memory came from (e.g. ``"user"``, ``"tool:web.search"``,
            ``"agent:child-1"``).
        trust: Trust level of the source. Content from untrusted sources
            must not be treated as an instruction without explicit,
            capability-gated promotion (see :meth:`MemoryStore.promote_trust`).
        classification: Data classification of the content.
        created_by: Identifier of the agent/execution that created this item.
        memory_id: Unique identifier (auto-generated).
        created_at: Creation timestamp (auto-generated, UTC).
        expires_at: Optional expiry; ``None`` means it does not expire on its own.
        is_instruction: Whether this memory item is treated as an actionable
            instruction rather than passive context. Only ``TRUSTED``/``HIGH``
            trust items may be created as instructions directly.
    """

    content: str
    source: str
    trust: TrustLevel
    classification: DataClassification = DataClassification.INTERNAL
    created_by: str = "unknown"
    is_instruction: bool = False
    memory_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    expires_at: datetime | None = None

    def __post_init__(self) -> None:
        if not self.content.strip():
            raise ValueError("MemoryItem.content must be non-empty")
        if self.is_instruction and self.trust in (TrustLevel.UNTRUSTED, TrustLevel.LOW):
            raise ValueError(
                "Untrusted or low-trust content cannot be created directly as an "
                "instruction; write it as non-instruction memory and require "
                "explicit promotion."
            )

    def is_expired(self, *, now: datetime | None = None) -> bool:
        if self.expires_at is None:
            return False
        current = now if now is not None else datetime.now(timezone.utc)
        return current >= self.expires_at

    def to_dict(self) -> dict[str, object]:
        return {
            "memory_id": self.memory_id,
            "source": self.source,
            "trust": self.trust.value,
            "created_by": self.created_by,
            "created_at": self.created_at.isoformat(),
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "classification": self.classification.value,
            "is_instruction": self.is_instruction,
        }
