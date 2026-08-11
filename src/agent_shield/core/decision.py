"""Canonical policy decision enum shared by the policy engine and event model."""

from __future__ import annotations

from enum import Enum


class Decision(str, Enum):
    """Outcome of a policy evaluation.

    Kept minimal and explicit per the engineering specification: policies
    must support at least ``allow``, ``deny``, ``require_approval`` and
    ``audit``.
    """

    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"
    AUDIT = "audit"
