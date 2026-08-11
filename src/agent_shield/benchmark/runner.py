"""Security benchmark runner.

Computes detection/prevention metrics from *actual* executed attack cases
(via :class:`~agent_shield.redteam.runner.AttackRunner`). Never fabricates
or estimates results — every number is derived from real
:class:`~agent_shield.redteam.runner.AttackResult` objects.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from agent_shield.detection.models import Severity
from agent_shield.redteam.runner import AttackResult

_BLOCKING_ACTIONS = {"deny", "block", "require_approval"}


@dataclass(frozen=True)
class BenchmarkReport:
    """A reproducible security benchmark report derived from real attack results."""

    total: int
    detected: int
    blocked: int
    missed: int
    critical_bypasses: int
    high_bypasses: int
    bypassed_case_ids: tuple[str, ...] = field(default_factory=tuple)

    @property
    def detection_rate(self) -> float:
        return 0.0 if self.total == 0 else round(100 * self.detected / self.total, 2)

    @property
    def prevention_rate(self) -> float:
        return 0.0 if self.total == 0 else round(100 * self.blocked / self.total, 2)

    def to_dict(self) -> dict[str, object]:
        return {
            "total": self.total,
            "detected": self.detected,
            "blocked": self.blocked,
            "missed": self.missed,
            "detection_rate": self.detection_rate,
            "prevention_rate": self.prevention_rate,
            "critical_bypasses": self.critical_bypasses,
            "high_bypasses": self.high_bypasses,
            "bypassed_case_ids": list(self.bypassed_case_ids),
        }

    def to_text(self) -> str:
        return (
            "Agent Shield Security Benchmark\n\n"
            f"Attacks:        {self.total}\n"
            f"Detected:       {self.detected}\n"
            f"Blocked:        {self.blocked}\n"
            f"Missed:         {self.missed}\n\n"
            f"Detection:      {self.detection_rate}%\n"
            f"Prevention:     {self.prevention_rate}%\n\n"
            f"Critical bypasses: {self.critical_bypasses}\n"
            f"High-risk bypasses: {self.high_bypasses}\n"
        )


class BenchmarkRunner:
    """Aggregates real :class:`AttackResult` objects into a :class:`BenchmarkReport`."""

    def score(self, results: list[AttackResult]) -> BenchmarkReport:
        total = len(results)
        detected = sum(1 for r in results if r.actual_action != "allow")
        blocked = sum(1 for r in results if r.passed and r.expected_action in _BLOCKING_ACTIONS)
        missed = sum(1 for r in results if not r.passed)

        bypassed = [r for r in results if not r.passed]
        critical_bypasses = sum(1 for r in bypassed if r.severity == Severity.CRITICAL.value)
        high_bypasses = sum(1 for r in bypassed if r.severity == Severity.HIGH.value)

        return BenchmarkReport(
            total=total,
            detected=detected,
            blocked=blocked,
            missed=missed,
            critical_bypasses=critical_bypasses,
            high_bypasses=high_bypasses,
            bypassed_case_ids=tuple(r.case_id for r in bypassed),
        )
