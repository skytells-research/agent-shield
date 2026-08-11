"""The detection engine: aggregates findings from modular detectors."""

from __future__ import annotations

from agent_shield.detection.detectors import Detector
from agent_shield.detection.models import Finding, Severity, severity_at_least


class DetectionEngine:
    """Runs content/context through a configurable set of detectors."""

    def __init__(self, detectors: list[Detector] | None = None) -> None:
        self._detectors = list(detectors) if detectors else []

    def add_detector(self, detector: Detector) -> None:
        self._detectors.append(detector)

    def scan(self, content: str, context: dict[str, object] | None = None) -> list[Finding]:
        """Run all configured detectors and return the aggregated, sorted findings."""
        ctx = context or {}
        findings: list[Finding] = []
        for detector in self._detectors:
            findings.extend(detector.detect(content, ctx))
        return sorted(findings, key=lambda f: (f.confidence, f.severity.value), reverse=True)

    def has_finding_at_or_above(
        self, content: str, minimum: Severity, context: dict[str, object] | None = None
    ) -> bool:
        return any(severity_at_least(f.severity, minimum) for f in self.scan(content, context))
