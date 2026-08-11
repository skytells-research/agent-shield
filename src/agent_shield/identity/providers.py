"""Workload-identity providers.

`AgentIdentity` itself is intentionally decoupled from any specific
authentication mechanism. This module provides the concrete integration
point the engineering specification calls for: something that resolves an
opaque, integrator-supplied token into a validated `AgentIdentity`,
without hard-coding a specific vendor.

Providers must fail closed: any invalid, expired, or malformed token must
raise `IdentityError`, never silently return a permissive identity.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Protocol

from agent_shield.core.errors import IdentityError
from agent_shield.core.identity import AgentIdentity, TrustLevel


class IdentityProvider(Protocol):
    """Resolves an opaque token into a validated :class:`AgentIdentity`."""

    def resolve(self, token: str) -> AgentIdentity: ...


class StaticIdentityProvider:
    """Maps pre-issued, integrator-controlled tokens to fixed identities.

    Intended for local development, testing, and simple deployments where
    identities are provisioned out-of-band. Production deployments
    integrating with OAuth, SPIFFE/SPIRE, or a cloud workload-identity
    service should implement :class:`IdentityProvider` directly, or use
    :class:`JwtIdentityProvider`.
    """

    def __init__(self, identities: dict[str, AgentIdentity]) -> None:
        self._identities = dict(identities)

    def resolve(self, token: str) -> AgentIdentity:
        identity = self._identities.get(token)
        if identity is None:
            raise IdentityError("unknown identity token")
        identity.require_not_expired()
        return identity


_REQUIRED_CLAIMS = ("sub", "exec", "tenant_id", "principal", "iat", "exp")


class JwtIdentityProvider:
    """Resolves an `AgentIdentity` from a signed JWT (workload-identity / OAuth-style token).

    This is the concrete abstraction point for future OAuth / SPIFFE-SPIRE
    / cloud-service-principal integrations: any of those systems can issue
    a JWT with the claims below, and this provider turns it into a
    validated `AgentIdentity` without Agent Shield depending on any
    specific identity vendor.

    Requires the optional `pyjwt` dependency (``pip install
    'agent-shield[jwt]'``).

    Expected claims:
        sub: agent_id
        exec: execution_id
        tenant_id: tenant_id
        principal: principal
        capabilities: list[str] (optional, defaults to empty)
        trust_level: one of "untrusted"/"low"/"medium"/"high"/"trusted" (optional)
        parent_agent: str (optional)
        iat / exp: standard JWT timestamp claims (required)
    """

    def __init__(
        self,
        *,
        key: str,
        algorithms: tuple[str, ...] = ("HS256",),
        issuer: str | None = None,
        audience: str | None = None,
        default_trust_level: TrustLevel = TrustLevel.LOW,
    ) -> None:
        self._key = key
        self._algorithms = algorithms
        self._issuer = issuer
        self._audience = audience
        self._default_trust_level = default_trust_level

    def resolve(self, token: str) -> AgentIdentity:
        try:
            import jwt
        except ImportError as exc:
            raise IdentityError(
                "JwtIdentityProvider requires the optional 'pyjwt' dependency: "
                "install with `pip install 'agent-shield[jwt]'`"
            ) from exc

        try:
            claims: dict[str, Any] = jwt.decode(
                token,
                self._key,
                algorithms=list(self._algorithms),
                issuer=self._issuer,
                audience=self._audience,
                options={"require": ["exp", "iat"]},
            )
        except jwt.PyJWTError as exc:
            raise IdentityError(f"invalid or expired identity token: {exc}") from exc

        missing = [claim for claim in _REQUIRED_CLAIMS if claim not in claims]
        if missing:
            raise IdentityError(f"identity token missing required claims: {missing}")

        trust_raw = claims.get("trust_level")
        try:
            trust_level = TrustLevel(trust_raw) if trust_raw else self._default_trust_level
        except ValueError as exc:
            raise IdentityError(f"invalid trust_level claim: {trust_raw!r}") from exc

        try:
            identity = AgentIdentity(
                agent_id=str(claims["sub"]),
                execution_id=str(claims["exec"]),
                tenant_id=str(claims["tenant_id"]),
                principal=str(claims["principal"]),
                parent_agent=claims.get("parent_agent"),
                capabilities=frozenset(claims.get("capabilities", [])),
                trust_level=trust_level,
                issued_at=datetime.fromtimestamp(claims["iat"], tz=timezone.utc),
                expires_at=datetime.fromtimestamp(claims["exp"], tz=timezone.utc),
            )
        except IdentityError:
            raise
        except (TypeError, ValueError) as exc:
            raise IdentityError(f"identity token produced an invalid identity: {exc}") from exc

        identity.require_not_expired()
        return identity
