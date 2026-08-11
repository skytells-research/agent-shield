"""Modular prompt-injection / unsafe-behavior detection engine."""

from agent_shield.detection.detectors import (
    DEFAULT_INJECTION_RULES,
    ContextualDetector,
    Detector,
    HeuristicDetector,
    ModelDetector,
    Rule,
    RuleDetector,
)
from agent_shield.detection.engine import DetectionEngine
from agent_shield.detection.models import Finding, Severity, severity_at_least

__all__ = [
    "Detector",
    "Rule",
    "RuleDetector",
    "DEFAULT_INJECTION_RULES",
    "HeuristicDetector",
    "ModelDetector",
    "ContextualDetector",
    "DetectionEngine",
    "Finding",
    "Severity",
    "severity_at_least",
]
