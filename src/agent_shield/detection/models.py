"""Structured detector findings.

Every detector, regardless of implementation strategy, returns the same
structured :class:`Finding` shape so findings from different detectors can
be aggregated, compared, and fed into policy/risk decisions uniformly.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


_SEVERITY_ORDER = {Severity.LOW: 0, Severity.MEDIUM: 1, Severity.HIGH: 2, Severity.CRITICAL: 3}


@dataclass(frozen=True)
class Finding:
    """A single structured detection result.

    Attributes:
        detector: Name of the detector that produced this finding.
        category: Attack/behavior category (e.g. ``"prompt_injection"``).
        severity: Coarse severity classification.
        confidence: Detector's confidence in ``[0.0, 1.0]``. Detectors must
            not claim perfect (1.0) confidence for heuristic/pattern matches.
        evidence: Supporting evidence fragments (already safe to log).
        recommended_action: One of ``allow``, ``deny``, ``require_approval``,
            ``audit``, ``block``. This is a *recommendation* only — the
            deterministic policy engine, not a detector, makes the final
            decision.
    """

    detector: str
    category: str
    severity: Severity
    confidence: float
    evidence: list[str] = field(default_factory=list)
    recommended_action: str = "audit"

    def __post_init__(self) -> None:
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError("Finding.confidence must be between 0.0 and 1.0")
        if self.recommended_action not in {"allow", "deny", "require_approval", "audit", "block"}:
            raise ValueError(f"Invalid recommended_action: {self.recommended_action!r}")

    def to_dict(self) -> dict[str, object]:
        return {
            "detector": self.detector,
            "category": self.category,
            "severity": self.severity.value,
            "confidence": self.confidence,
            "evidence": list(self.evidence),
            "recommended_action": self.recommended_action,
        }


def severity_at_least(severity: Severity, minimum: Severity) -> bool:
    return _SEVERITY_ORDER[severity] >= _SEVERITY_ORDER[minimum]
