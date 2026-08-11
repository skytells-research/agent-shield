"""Vendor-neutral data classification model.

Classifications are ordered from least to most sensitive. This module
defines the taxonomy only; scanning/detection lives in
:mod:`agent_shield.data.dlp`.
"""

from __future__ import annotations

from enum import Enum


class DataClassification(str, Enum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    SENSITIVE = "sensitive"
    CREDENTIAL = "credential"
    SECRET = "secret"


_CLASSIFICATION_ORDER = {
    DataClassification.PUBLIC: 0,
    DataClassification.INTERNAL: 1,
    DataClassification.CONFIDENTIAL: 2,
    DataClassification.SENSITIVE: 3,
    DataClassification.CREDENTIAL: 4,
    DataClassification.SECRET: 5,
}


def is_at_least(classification: DataClassification, minimum: DataClassification) -> bool:
    return _CLASSIFICATION_ORDER[classification] >= _CLASSIFICATION_ORDER[minimum]


def classification_rank(classification: DataClassification) -> int:
    """Return the ordinal rank of a classification (higher = more sensitive)."""
    return _CLASSIFICATION_ORDER[classification]
