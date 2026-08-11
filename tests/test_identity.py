"""Tests for the agent identity model."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from agent_shield.core.errors import IdentityError
from agent_shield.core.identity import AgentIdentity, TrustLevel


def _identity(**overrides: object) -> AgentIdentity:
    now = datetime.now(timezone.utc)
    defaults: dict[str, object] = dict(
        agent_id="agent-1",
        execution_id="exec-1",
        tenant_id="tenant-1",
        principal="user@example.com",
        capabilities=frozenset({"tool:email.send"}),
        trust_level=TrustLevel.MEDIUM,
        issued_at=now,
        expires_at=now + timedelta(hours=1),
    )
    defaults.update(overrides)
    return AgentIdentity(**defaults)  # type: ignore[arg-type]


def test_valid_identity_happy_path() -> None:
    identity = _identity()
    assert identity.has_capability("tool:email.send")
    assert not identity.is_expired()


def test_missing_required_field_raises() -> None:
    with pytest.raises(IdentityError):
        _identity(agent_id="")


def test_naive_datetime_rejected() -> None:
    now = datetime.now(timezone.utc)
    with pytest.raises(IdentityError):
        _identity(issued_at=now.replace(tzinfo=None))


def test_expires_before_issued_rejected() -> None:
    now = datetime.now(timezone.utc)
    with pytest.raises(IdentityError):
        _identity(issued_at=now, expires_at=now - timedelta(seconds=1))


def test_is_expired_boundary() -> None:
    now = datetime.now(timezone.utc)
    identity = _identity(issued_at=now - timedelta(hours=2), expires_at=now)
    # At the exact expiry instant, the identity must already be considered expired (fail closed).
    assert identity.is_expired(now=now)


def test_require_not_expired_raises_on_expired_identity() -> None:
    now = datetime.now(timezone.utc)
    identity = _identity(issued_at=now - timedelta(hours=2), expires_at=now - timedelta(hours=1))
    with pytest.raises(IdentityError):
        identity.require_not_expired(now=now)


def test_has_capability_denies_unlisted_capability() -> None:
    identity = _identity(capabilities=frozenset({"tool:email.send"}))
    assert not identity.has_capability("tool:shell.exec")


def test_trust_level_ordering() -> None:
    identity = _identity(trust_level=TrustLevel.MEDIUM)
    assert identity.is_at_least(TrustLevel.LOW)
    assert not identity.is_at_least(TrustLevel.HIGH)


def test_to_dict_is_json_safe_and_sorts_capabilities() -> None:
    identity = _identity(capabilities=frozenset({"b", "a"}))
    payload = identity.to_dict()
    assert payload["capabilities"] == ["a", "b"]
    assert isinstance(payload["issued_at"], str)
