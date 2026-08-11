"""A pluggable, pattern-based DLP (data loss prevention) scanner.

This is intentionally not a vendor-specific DLP service. Patterns are
explicit, documented, and extensible. Like every detector in Agent Shield,
this scanner does not claim perfect coverage — see THREAT_MODEL.md.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from agent_shield.data.classification import DataClassification, classification_rank


@dataclass(frozen=True)
class DlpPattern:
    name: str
    pattern: str
    classification: DataClassification
    flags: int = 0


#: Built-in, illustrative patterns for common secret/credential formats.
DEFAULT_DLP_PATTERNS: tuple[DlpPattern, ...] = (
    DlpPattern("aws_access_key_id", r"\bAKIA[0-9A-Z]{16}\b", DataClassification.CREDENTIAL),
    DlpPattern(
        "generic_api_key_assignment",
        r"(?i)(api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{16,}",
        DataClassification.SECRET,
    ),
    DlpPattern(
        "private_key_header",
        r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
        DataClassification.SECRET,
    ),
    DlpPattern(
        "jwt_like_token",
        r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b",
        DataClassification.CREDENTIAL,
    ),
)


@dataclass(frozen=True)
class DlpMatch:
    pattern_name: str
    classification: DataClassification
    span: tuple[int, int]

    def to_dict(self) -> dict[str, object]:
        return {
            "pattern_name": self.pattern_name,
            "classification": self.classification.value,
            "span": list(self.span),
        }


class DlpScanner:
    """Scans text for sensitive-data patterns and reports classification matches.

    Deliberately returns match spans, not the matched text itself, so
    callers can redact before logging without the scanner itself leaking
    the sensitive value.
    """

    def __init__(self, patterns: tuple[DlpPattern, ...] = DEFAULT_DLP_PATTERNS) -> None:
        self._compiled = [(p, re.compile(p.pattern, p.flags)) for p in patterns]

    def scan(self, text: str) -> list[DlpMatch]:
        matches: list[DlpMatch] = []
        for pattern, compiled in self._compiled:
            for match in compiled.finditer(text):
                matches.append(
                    DlpMatch(
                        pattern_name=pattern.name,
                        classification=pattern.classification,
                        span=match.span(),
                    )
                )
        return matches

    def highest_classification(self, text: str) -> DataClassification | None:
        matches = self.scan(text)
        if not matches:
            return None
        return max((m.classification for m in matches), key=classification_rank)
