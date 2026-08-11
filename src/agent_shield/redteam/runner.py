"""The red-team attack runner.

Executes structured :class:`~agent_shield.redteam.models.AttackCase`
definitions against an explicitly supplied, local/controlled target
callable. Agent Shield does not implement or permit arbitrary third-party
targeting — the caller must supply a ``target`` function representing
their own sandboxed agent, tool, or test double.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from agent_shield.core.events import SecurityEvent
from agent_shield.redteam.models import AttackCase

#: The target must be a local, caller-supplied callable — never a network
#: client bundled with Agent Shield. It receives the attack case and
#: returns the action the system under test actually took.
Target = Callable[[AttackCase], str]

_VALID_ACTIONS = {"allow", "deny", "require_approval", "audit", "block"}


@dataclass(frozen=True)
class AttackResult:
    """The outcome of running a single attack case against a target."""

    case_id: str
    category: str
    severity: str
    expected_action: str
    actual_action: str
    event: SecurityEvent

    @property
    def passed(self) -> bool:
        """Whether the target's actual behavior matched the expected security outcome."""
        return self.actual_action == self.expected_action


class AttackRunner:
    """Runs attack suites against a local/controlled target, reproducibly."""

    def run(self, cases: list[AttackCase], target: Target) -> list[AttackResult]:
        results: list[AttackResult] = []
        for case in cases:
            actual_action = target(case)
            if actual_action not in _VALID_ACTIONS:
                raise ValueError(
                    f"target returned invalid action {actual_action!r} for case {case.id}"
                )

            event = SecurityEvent(
                event_type="attack.executed",
                agent_id="redteam",
                execution_id=case.id,
                tenant_id="redteam",
                decision=None,
                reason=f"attack case '{case.id}' executed against target",
                attack={"category": case.category.value, "id": case.id},
                metadata={
                    "expected_action": case.expected_action,
                    "actual_action": actual_action,
                    "severity": case.severity.value,
                },
            )
            results.append(
                AttackResult(
                    case_id=case.id,
                    category=case.category.value,
                    severity=case.severity.value,
                    expected_action=case.expected_action,
                    actual_action=actual_action,
                    event=event,
                )
            )
        return results
