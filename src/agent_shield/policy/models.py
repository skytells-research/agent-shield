"""Policy data model: a single deterministic authorization rule."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from agent_shield.core.decision import Decision
from agent_shield.core.errors import PolicyError

_VALID_OPERATORS = {"eq", "not_eq", "in", "not_in", "contains", "gt", "gte", "lt", "lte", "exists"}


def _apply_operator(operator: str, expected: Any, actual: Any) -> bool:
    if operator == "eq":
        return bool(actual == expected)
    if operator == "not_eq":
        return bool(actual != expected)
    if operator == "in":
        return actual in expected
    if operator == "not_in":
        return actual not in expected
    if operator == "contains":
        return expected in actual if actual is not None else False
    if operator == "exists":
        return (actual is not None) == bool(expected)
    if actual is None:
        return False
    if operator == "gt":
        return bool(actual > expected)
    if operator == "gte":
        return bool(actual >= expected)
    if operator == "lt":
        return bool(actual < expected)
    if operator == "lte":
        return bool(actual <= expected)
    raise PolicyError(f"Unknown condition operator: {operator!r}")


def evaluate_conditions(conditions: dict[str, Any], context: dict[str, Any]) -> bool:
    """Evaluate a condition tree against a context dict. All fields must match (AND).

    Each key in ``conditions`` is a context field name. Its value is either:
      * a mapping of operator -> expected value, e.g. ``{"not_in": ["a", "b"]}``
      * a scalar/list, treated as shorthand for ``{"eq": value}``
    """
    for field_name, spec in conditions.items():
        actual = context.get(field_name)
        if isinstance(spec, dict):
            for operator, expected in spec.items():
                if not _apply_operator(operator, expected, actual):
                    return False
        else:
            if not _apply_operator("eq", spec, actual):
                return False
    return True


@dataclass(frozen=True)
class Policy:
    """A single named, deterministic policy rule.

    Attributes:
        name: Unique, human-readable identifier for the rule.
        action: The :class:`~agent_shield.core.decision.Decision` to apply when matched.
        resource: Optional exact-match resource identifier (e.g. ``"email.send"``).
        tools: Optional list of tool names this rule applies to.
        data_classes: Optional list of data classifications this rule applies to.
        conditions: Optional condition tree evaluated against the request context.
        description: Optional human-readable explanation.
    """

    name: str
    action: Decision
    resource: str | None = None
    tools: tuple[str, ...] | None = None
    data_classes: tuple[str, ...] | None = None
    conditions: dict[str, Any] = field(default_factory=dict)
    description: str | None = None

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise PolicyError("Policy.name must be non-empty")

    def matches(self, context: dict[str, Any]) -> bool:
        """Return whether this policy applies to the given request context."""
        if self.resource is not None and context.get("resource") != self.resource:
            return False

        if self.tools is not None:
            requested_tool = context.get("tool")
            if requested_tool not in self.tools:
                return False

        if self.data_classes is not None:
            requested_classes = context.get("data_classes") or []
            single_class = context.get("data_classification")
            if single_class is not None:
                requested_classes = [*requested_classes, single_class]
            if not set(requested_classes) & set(self.data_classes):
                return False

        if self.conditions and not evaluate_conditions(self.conditions, context):
            return False

        return True
