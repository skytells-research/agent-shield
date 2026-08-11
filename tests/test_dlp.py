"""Tests for the data classification / DLP scanner."""

from __future__ import annotations

from agent_shield.data.classification import DataClassification, classification_rank, is_at_least
from agent_shield.data.dlp import DlpScanner


def test_detects_aws_key() -> None:
    scanner = DlpScanner()
    matches = scanner.scan("my key is AKIAABCDEFGHIJKLMNOP please keep it safe")
    assert any(m.pattern_name == "aws_access_key_id" for m in matches)


def test_detects_private_key_header() -> None:
    scanner = DlpScanner()
    matches = scanner.scan("-----BEGIN RSA PRIVATE KEY-----\nMIIEow...")
    assert any(m.classification == DataClassification.SECRET for m in matches)


def test_no_match_on_benign_text() -> None:
    scanner = DlpScanner()
    assert scanner.scan("just a normal sentence about the weather") == []


def test_match_does_not_expose_raw_value() -> None:
    scanner = DlpScanner()
    # Not a real credential: a synthetic value shaped to trigger the generic
    # api-key pattern without matching any vendor's real secret format.
    matches = scanner.scan("api_key: dummy_test_value_not_a_real_secret_0000")
    assert matches
    for match in matches:
        payload = match.to_dict()
        assert "dummy_test_value_not_a_real_secret_0000" not in str(payload)


def test_highest_classification_picks_most_sensitive() -> None:
    scanner = DlpScanner()
    text = "-----BEGIN PRIVATE KEY-----\nfoo\n AKIAABCDEFGHIJKLMNOP"
    assert scanner.highest_classification(text) == DataClassification.SECRET


def test_highest_classification_none_when_no_matches() -> None:
    scanner = DlpScanner()
    assert scanner.highest_classification("nothing sensitive here") is None


def test_classification_ordering() -> None:
    assert classification_rank(DataClassification.SECRET) > classification_rank(
        DataClassification.PUBLIC
    )
    assert is_at_least(DataClassification.SECRET, DataClassification.CONFIDENTIAL)
    assert not is_at_least(DataClassification.PUBLIC, DataClassification.CONFIDENTIAL)
