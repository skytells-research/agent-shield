"""The Agent Shield policy engine.

Policy evaluation is deterministic and fully independent of any LLM
reasoning: given the same ordered policy list and the same request context,
the result is always the same. The engine never consults a model to make or
override a decision.

Evaluation order is first-match-wins over the policies as configured, which
keeps rule precedence explicit, inspectable, and testable. If no rule
matches, the engine's ``default_action`` applies (defaults to ``deny``,
i.e. fail closed).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from agent_shield.core.decision import Decision
from agent_shield.policy.models import Policy


@dataclass(frozen=True)
class PolicyDecisionResult:
    """The outcome of evaluating a request context against a policy set."""

    decision: Decision
    policy_name: str | None
    reason: str


class PolicyEngine:
    """Evaluates request contexts against an ordered set of policies."""

    def __init__(
        self,
        policies: list[Policy] | None = None,
        *,
        default_action: Decision = Decision.DENY,
    ) -> None:
        self._policies: list[Policy] = list(policies) if policies else []
        self.default_action = default_action

    @property
    def policies(self) -> tuple[Policy, ...]:
        return tuple(self._policies)

    def add_policy(self, policy: Policy) -> None:
        self._policies.append(policy)

    def evaluate(self, context: dict[str, Any]) -> PolicyDecisionResult:
        """Evaluate ``context`` against all configured policies.

        Returns the first matching policy's decision. Fails closed (returns
        ``default_action``, which itself defaults to ``deny``) when no
        policy matches.
        """
        for policy in self._policies:
            if policy.matches(context):
                return PolicyDecisionResult(
                    decision=policy.action,
                    policy_name=policy.name,
                    reason=f"matched policy '{policy.name}'",
                )

        return PolicyDecisionResult(
            decision=self.default_action,
            policy_name=None,
            reason="no policy matched; applying default_action",
        )
