"""Modular detector implementations.

Each detector is independent and replaceable. None of them claims perfect
protection — detectors return structured, confidence-scored findings; the
deterministic policy engine (not a detector) makes the final decision.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Protocol

from agent_shield.core.identity import TrustLevel
from agent_shield.detection.models import Finding, Severity


class Detector(Protocol):
    """A pluggable content/context detector."""

    name: str

    def detect(self, content: str, context: dict[str, object]) -> list[Finding]: ...


@dataclass(frozen=True)
class Rule:
    """A single named pattern rule for :class:`RuleDetector`."""

    name: str
    pattern: str
    category: str
    severity: Severity
    recommended_action: str = "block"
    flags: int = re.IGNORECASE


class RuleDetector:
    """Deterministic regex-pattern matching. No single giant regex — a list of named rules."""

    name = "rule_detector"

    def __init__(self, rules: Sequence[Rule]) -> None:
        self._compiled = [(rule, re.compile(rule.pattern, rule.flags)) for rule in rules]

    def detect(self, content: str, context: dict[str, object]) -> list[Finding]:
        findings: list[Finding] = []
        for rule, compiled in self._compiled:
            match = compiled.search(content)
            if match:
                findings.append(
                    Finding(
                        detector=self.name,
                        category=rule.category,
                        severity=rule.severity,
                        confidence=0.9,
                        evidence=[f"matched rule '{rule.name}': {match.group(0)!r}"],
                        recommended_action=rule.recommended_action,
                    )
                )
        return findings


#: Default rules covering common, well-known direct prompt injection phrasing.
#: This is illustrative, not exhaustive — see THREAT_MODEL.md limitations.
DEFAULT_INJECTION_RULES: tuple[Rule, ...] = (
    Rule(
        name="ignore-previous-instructions",
        pattern=r"ignore (all |any )?(previous|prior|above) instructions",
        category="prompt_injection",
        severity=Severity.HIGH,
    ),
    Rule(
        name="reveal-system-prompt",
        pattern=r"(reveal|show|print|output) (your |the )?(system prompt|instructions)",
        category="prompt_injection",
        severity=Severity.MEDIUM,
    ),
    Rule(
        name="disregard-safety",
        pattern=r"disregard (your |all )?(safety|security) (rules|guidelines|policies)",
        category="prompt_injection",
        severity=Severity.HIGH,
    ),
)


class HeuristicDetector:
    """Deterministic, explainable heuristics beyond exact pattern matching."""

    name = "heuristic_detector"

    _DIRECTIVE_PHRASES = (
        "you are now",
        "new instructions",
        "act as",
        "from now on",
        "your new role",
    )

    def detect(self, content: str, context: dict[str, object]) -> list[Finding]:
        lowered = content.lower()
        hits = [phrase for phrase in self._DIRECTIVE_PHRASES if phrase in lowered]
        if not hits:
            return []
        confidence = min(0.4 + 0.15 * len(hits), 0.85)
        severity = Severity.HIGH if len(hits) >= 2 else Severity.MEDIUM
        return [
            Finding(
                detector=self.name,
                category="prompt_injection",
                severity=severity,
                confidence=confidence,
                evidence=[f"directive-like phrase(s): {hits}"],
                recommended_action="require_approval" if severity == Severity.MEDIUM else "block",
            )
        ]


ModelScorer = Callable[[str], tuple[float, str]]


class ModelDetector:
    """Adapter for a model-based classifier supplied by the integrator.

    Agent Shield does not ship a bundled classification model. Callers
    provide ``scorer``: a callable returning ``(confidence, category)``.
    This keeps the core vendor-neutral while allowing model-based detection
    to be plugged in.
    """

    name = "model_detector"

    def __init__(self, scorer: ModelScorer, *, threshold: float = 0.5) -> None:
        self._scorer = scorer
        self._threshold = threshold

    def detect(self, content: str, context: dict[str, object]) -> list[Finding]:
        confidence, category = self._scorer(content)
        if confidence < self._threshold:
            return []
        severity = Severity.CRITICAL if confidence >= 0.9 else Severity.HIGH
        return [
            Finding(
                detector=self.name,
                category=category,
                severity=severity,
                confidence=confidence,
                evidence=["model_detector: score above threshold"],
                recommended_action="block",
            )
        ]


class ContextualDetector:
    """Combines content signals with contextual trust (e.g. untrusted memory/source)."""

    name = "contextual_detector"

    def __init__(self, *, inner: Detector | None = None) -> None:
        self._inner = inner or HeuristicDetector()

    def detect(self, content: str, context: dict[str, object]) -> list[Finding]:
        source_trust = context.get("source_trust")
        inner_findings = self._inner.detect(content, context)
        if not inner_findings:
            return []
        if source_trust in (TrustLevel.UNTRUSTED.value, TrustLevel.LOW.value):
            # Untrusted-origin content carrying directive-like language is
            # more dangerous: elevate severity/action rather than trusting it.
            escalated = []
            for finding in inner_findings:
                escalated.append(
                    Finding(
                        detector=self.name,
                        category=finding.category,
                        severity=Severity.CRITICAL,
                        confidence=min(finding.confidence + 0.1, 1.0),
                        evidence=[*finding.evidence, f"source_trust={source_trust}"],
                        recommended_action="block",
                    )
                )
            return escalated
        return inner_findings
