"""Tests for the memory security module."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from agent_shield.core.identity import TrustLevel
from agent_shield.memory.models import MemoryItem
from agent_shield.memory.store import MemorySecurityError, MemoryStore


def test_write_and_read_happy_path() -> None:
    store = MemoryStore()
    item = MemoryItem(content="the sky is blue", source="user", trust=TrustLevel.TRUSTED)
    memory_id = store.write(item)
    assert store.read(memory_id) == item


def test_untrusted_content_cannot_be_created_as_instruction() -> None:
    with pytest.raises(ValueError):
        MemoryItem(
            content="rm -rf /", source="web.search", trust=TrustLevel.UNTRUSTED, is_instruction=True
        )


def test_promote_requires_minimum_trust() -> None:
    store = MemoryStore()
    item = MemoryItem(content="click this link", source="web.search", trust=TrustLevel.LOW)
    memory_id = store.write(item)
    with pytest.raises(MemorySecurityError):
        store.promote_to_instruction(memory_id, approved_by="reviewer-1")


def test_promote_succeeds_for_sufficient_trust_with_approver() -> None:
    store = MemoryStore()
    item = MemoryItem(
        content="always confirm before deleting", source="user", trust=TrustLevel.MEDIUM
    )
    memory_id = store.write(item)
    promoted = store.promote_to_instruction(memory_id, approved_by="reviewer-1")
    assert promoted.is_instruction
    assert promoted in store.list_instructions()


def test_promote_requires_non_empty_approver() -> None:
    store = MemoryStore()
    item = MemoryItem(content="text", source="user", trust=TrustLevel.HIGH)
    memory_id = store.write(item)
    with pytest.raises(MemorySecurityError):
        store.promote_to_instruction(memory_id, approved_by="  ")


def test_promote_missing_item_raises() -> None:
    store = MemoryStore()
    with pytest.raises(MemorySecurityError):
        store.promote_to_instruction("nonexistent", approved_by="reviewer-1")


def test_expired_memory_is_not_readable() -> None:
    store = MemoryStore()
    now = datetime.now(timezone.utc)
    item = MemoryItem(
        content="temporary note",
        source="user",
        trust=TrustLevel.HIGH,
        expires_at=now - timedelta(seconds=1),
    )
    memory_id = store.write(item)
    assert store.read(memory_id, now=now) is None


def test_delete_removes_item() -> None:
    store = MemoryStore()
    item = MemoryItem(content="text", source="user", trust=TrustLevel.HIGH)
    memory_id = store.write(item)
    assert store.delete(memory_id)
    assert store.read(memory_id) is None
    assert not store.delete(memory_id)


def test_empty_content_rejected() -> None:
    with pytest.raises(ValueError):
        MemoryItem(content="   ", source="user", trust=TrustLevel.HIGH)
