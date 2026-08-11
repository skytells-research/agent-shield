"""Tests for workload-identity providers."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from agent_shield.core.errors import IdentityError
from agent_shield.core.identity import AgentIdentity, TrustLevel
from agent_shield.identity.providers import JwtIdentityProvider, StaticIdentityProvider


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


def test_static_provider_happy_path() -> None:
    identity = _identity()
    provider = StaticIdentityProvider({"tok-1": identity})
    assert provider.resolve("tok-1") is identity


def test_static_provider_unknown_token_denies() -> None:
    provider = StaticIdentityProvider({})
    with pytest.raises(IdentityError):
        provider.resolve("unknown")


def test_static_provider_expired_identity_denies() -> None:
    now = datetime.now(timezone.utc)
    identity = _identity(issued_at=now - timedelta(hours=2), expires_at=now - timedelta(hours=1))
    provider = StaticIdentityProvider({"tok-1": identity})
    with pytest.raises(IdentityError):
        provider.resolve("tok-1")


pytest.importorskip("jwt")
import jwt as pyjwt  # noqa: E402


def _encode(claims: dict[str, object], key: str = "test-secret") -> str:
    return pyjwt.encode(claims, key, algorithm="HS256")


def test_jwt_provider_happy_path() -> None:
    now = datetime.now(timezone.utc)
    token = _encode(
        {
            "sub": "agent-1",
            "exec": "exec-1",
            "tenant_id": "tenant-1",
            "principal": "user@example.com",
            "capabilities": ["tool:email.send"],
            "trust_level": "high",
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(hours=1)).timestamp()),
        }
    )
    provider = JwtIdentityProvider(key="test-secret")
    identity = provider.resolve(token)
    assert identity.agent_id == "agent-1"
    assert identity.trust_level == TrustLevel.HIGH
    assert identity.has_capability("tool:email.send")


def test_jwt_provider_rejects_bad_signature() -> None:
    now = datetime.now(timezone.utc)
    token = _encode(
        {
            "sub": "agent-1",
            "exec": "exec-1",
            "tenant_id": "tenant-1",
            "principal": "user@example.com",
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(hours=1)).timestamp()),
        },
        key="wrong-secret",
    )
    provider = JwtIdentityProvider(key="test-secret")
    with pytest.raises(IdentityError):
        provider.resolve(token)


def test_jwt_provider_rejects_expired_token() -> None:
    now = datetime.now(timezone.utc)
    token = _encode(
        {
            "sub": "agent-1",
            "exec": "exec-1",
            "tenant_id": "tenant-1",
            "principal": "user@example.com",
            "iat": int((now - timedelta(hours=2)).timestamp()),
            "exp": int((now - timedelta(hours=1)).timestamp()),
        }
    )
    provider = JwtIdentityProvider(key="test-secret")
    with pytest.raises(IdentityError):
        provider.resolve(token)


def test_jwt_provider_rejects_missing_claims() -> None:
    now = datetime.now(timezone.utc)
    token = _encode(
        {"sub": "agent-1", "iat": int(now.timestamp()), "exp": int(now.timestamp()) + 60}
    )
    provider = JwtIdentityProvider(key="test-secret")
    with pytest.raises(IdentityError):
        provider.resolve(token)


def test_jwt_provider_rejects_invalid_trust_level() -> None:
    now = datetime.now(timezone.utc)
    token = _encode(
        {
            "sub": "agent-1",
            "exec": "exec-1",
            "tenant_id": "tenant-1",
            "principal": "user@example.com",
            "trust_level": "godlike",
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(hours=1)).timestamp()),
        }
    )
    provider = JwtIdentityProvider(key="test-secret")
    with pytest.raises(IdentityError):
        provider.resolve(token)


def test_jwt_provider_defaults_to_low_trust_when_unspecified() -> None:
    now = datetime.now(timezone.utc)
    token = _encode(
        {
            "sub": "agent-1",
            "exec": "exec-1",
            "tenant_id": "tenant-1",
            "principal": "user@example.com",
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(hours=1)).timestamp()),
        }
    )
    provider = JwtIdentityProvider(key="test-secret")
    identity = provider.resolve(token)
    assert identity.trust_level == TrustLevel.LOW
