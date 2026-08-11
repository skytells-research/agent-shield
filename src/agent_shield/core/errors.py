"""Shared exception hierarchy for Agent Shield.

All security-relevant failures raise a subclass of :class:`AgentShieldError`
so callers can fail closed on any Agent Shield error without needing to know
about every specific failure mode.
"""

from __future__ import annotations


class AgentShieldError(Exception):
    """Base class for all Agent Shield errors."""


class IdentityError(AgentShieldError):
    """Raised when an :class:`~agent_shield.core.identity.AgentIdentity` is invalid or expired."""


class PolicyError(AgentShieldError):
    """Raised when a policy definition is invalid or cannot be evaluated."""


class ToolSecurityError(AgentShieldError):
    """Raised when a tool request violates a security invariant.

    This is distinct from a policy ``deny`` decision: a policy denial is an
    expected, recorded outcome, whereas a :class:`ToolSecurityError` signals
    that the request could not even be safely evaluated (e.g. missing
    identity, malformed request) and must fail closed.
    """
