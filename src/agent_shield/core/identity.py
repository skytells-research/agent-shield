"""Agent identity model.

Every agent execution that touches Agent Shield must carry an
:class:`AgentIdentity`. Identity is deliberately decoupled from API keys so
that future workload-identity integrations (OAuth, SPIFFE/SPIRE, cloud
service principals, etc.) can be layered on without changing the core
security model.

Identity propagates through: Agent -> Tool -> MCP -> External Service.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum

from agent_shield.core.errors import IdentityError


class TrustLevel(str, Enum):
    """Coarse-grained trust classification for an agent identity.

    Trust level is an input to policy and risk decisions; it does not itself
    grant capabilities.
    """

    UNTRUSTED = "untrusted"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    TRUSTED = "trusted"


_TRUST_ORDER = {
    TrustLevel.UNTRUSTED: 0,
    TrustLevel.LOW: 1,
    TrustLevel.MEDIUM: 2,
    TrustLevel.HIGH: 3,
    TrustLevel.TRUSTED: 4,
}


def trust_rank(level: TrustLevel) -> int:
    """Return the ordinal rank of a trust level (higher = more trusted)."""
    return _TRUST_ORDER[level]


@dataclass(frozen=True)
class AgentIdentity:
    """First-class identity for a single agent execution.

    Attributes:
        agent_id: Stable identifier for the agent (not the execution).
        execution_id: Unique identifier for this specific execution/run.
        tenant_id: Tenant/organization boundary the agent operates within.
        principal: The human or service principal on whose behalf the agent acts.
        capabilities: Explicit, granted capability strings (e.g. ``"tool:shell.exec"``).
        trust_level: Coarse trust classification, used by policy/risk evaluation.
        issued_at: Timezone-aware timestamp the identity was issued.
        expires_at: Timezone-aware timestamp the identity is no longer valid.
        parent_agent: Optional identifier of a parent agent, for delegation chains.
    """

    agent_id: str
    execution_id: str
    tenant_id: str
    principal: str
    capabilities: frozenset[str]
    trust_level: TrustLevel
    issued_at: datetime
    expires_at: datetime
    parent_agent: str | None = field(default=None)

    def __post_init__(self) -> None:
        for name in ("agent_id", "execution_id", "tenant_id", "principal"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise IdentityError(f"AgentIdentity.{name} must be a non-empty string")

        if self.issued_at.tzinfo is None or self.expires_at.tzinfo is None:
            raise IdentityError(
                "AgentIdentity.issued_at and expires_at must be timezone-aware datetimes"
            )

        if self.expires_at <= self.issued_at:
            raise IdentityError("AgentIdentity.expires_at must be after issued_at")

    def is_expired(self, *, now: datetime | None = None) -> bool:
        """Return whether this identity is expired as of ``now`` (defaults to UTC now)."""
        current = now if now is not None else datetime.now(timezone.utc)
        if current.tzinfo is None:
            raise IdentityError("'now' must be a timezone-aware datetime")
        return current >= self.expires_at

    def has_capability(self, capability: str) -> bool:
        """Return whether this identity has been explicitly granted ``capability``."""
        return capability in self.capabilities

    def is_at_least(self, minimum: TrustLevel) -> bool:
        """Return whether this identity's trust level meets or exceeds ``minimum``."""
        return _TRUST_ORDER[self.trust_level] >= _TRUST_ORDER[minimum]

    def require_not_expired(self, *, now: datetime | None = None) -> None:
        """Raise :class:`IdentityError` if this identity is expired. Fail closed."""
        if self.is_expired(now=now):
            raise IdentityError(
                f"AgentIdentity {self.agent_id}/{self.execution_id} expired at "
                f"{self.expires_at.isoformat()}"
            )

    def to_dict(self) -> dict[str, object]:
        """Serialize to a plain, JSON-safe dictionary for evidence/telemetry."""
        return {
            "agent_id": self.agent_id,
            "execution_id": self.execution_id,
            "tenant_id": self.tenant_id,
            "principal": self.principal,
            "parent_agent": self.parent_agent,
            "capabilities": sorted(self.capabilities),
            "trust_level": self.trust_level.value,
            "issued_at": self.issued_at.isoformat(),
            "expires_at": self.expires_at.isoformat(),
        }
