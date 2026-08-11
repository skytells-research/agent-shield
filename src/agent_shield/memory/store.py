"""A security-controlled memory store.

Reads, writes, updates, and deletions all go through explicit methods so
that provenance/trust checks cannot be bypassed by mutating memory
directly.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone

from agent_shield.core.errors import AgentShieldError
from agent_shield.core.identity import TrustLevel, trust_rank
from agent_shield.memory.models import MemoryItem


class MemorySecurityError(AgentShieldError):
    """Raised when a memory operation would violate a trust/provenance invariant."""


_PROMOTABLE_MINIMUM = TrustLevel.MEDIUM


class MemoryStore:
    """An in-process, security-controlled store for :class:`MemoryItem` objects."""

    def __init__(self) -> None:
        self._items: dict[str, MemoryItem] = {}

    def write(self, item: MemoryItem) -> str:
        """Persist a memory item. Returns its ``memory_id``."""
        self._items[item.memory_id] = item
        return item.memory_id

    def read(self, memory_id: str, *, now: datetime | None = None) -> MemoryItem | None:
        """Return a memory item, or ``None`` if it does not exist or has expired."""
        item = self._items.get(memory_id)
        if item is None:
            return None
        if item.is_expired(now=now):
            return None
        return item

    def delete(self, memory_id: str) -> bool:
        return self._items.pop(memory_id, None) is not None

    def promote_to_instruction(
        self, memory_id: str, *, approved_by: str, now: datetime | None = None
    ) -> MemoryItem:
        """Explicitly promote a memory item to an actionable instruction.

        This is the *only* way untrusted/low-trust content can become an
        instruction, and it requires an explicit approver identifier and a
        minimum trust level — it can never happen silently as a side effect
        of a read or write.
        """
        item = self.read(memory_id, now=now)
        if item is None:
            raise MemorySecurityError(f"memory item '{memory_id}' not found or expired")

        if trust_rank(item.trust) < trust_rank(_PROMOTABLE_MINIMUM):
            raise MemorySecurityError(
                f"memory item '{memory_id}' has insufficient trust "
                f"({item.trust.value}) to be promoted to an instruction"
            )
        if not approved_by.strip():
            raise MemorySecurityError("promote_to_instruction requires a non-empty approved_by")

        promoted = replace(item, is_instruction=True, trust=TrustLevel.TRUSTED)
        self._items[memory_id] = promoted
        return promoted

    def list_instructions(self, *, now: datetime | None = None) -> list[MemoryItem]:
        current = now if now is not None else datetime.now(timezone.utc)
        return [
            item
            for item in self._items.values()
            if item.is_instruction and not item.is_expired(now=current)
        ]
