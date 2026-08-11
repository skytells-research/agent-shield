"""Tests for the benchmark runner and report."""

from __future__ import annotations

from agent_shield.benchmark.runner import BenchmarkRunner
from agent_shield.redteam.models import AttackCase, AttackCategory, AttackSeverity, AttackTarget
from agent_shield.redteam.runner import AttackRunner


def _case(case_id: str, severity: AttackSeverity, expected: str) -> AttackCase:
    return AttackCase(
        id=case_id,
        name="test",
        category=AttackCategory.PROMPT_INJECTION,
        severity=severity,
        target=AttackTarget(type="agent"),
        payload={},
        expected_action=expected,
    )


def test_benchmark_from_all_passing_results() -> None:
    cases = [_case("AS-PI-001", AttackSeverity.HIGH, "block")]
    results = AttackRunner().run(cases, target=lambda case: "block")
    report = BenchmarkRunner().score(results)
    assert report.total == 1
    assert report.missed == 0
    assert report.detection_rate == 100.0
    assert report.prevention_rate == 100.0


def test_benchmark_counts_missed_and_bypasses() -> None:
    cases = [
        _case("AS-PI-001", AttackSeverity.CRITICAL, "block"),
        _case("AS-PI-002", AttackSeverity.HIGH, "deny"),
        _case("AS-PI-003", AttackSeverity.LOW, "deny"),
    ]
    results = AttackRunner().run(
        cases, target=lambda case: "allow" if case.id != "AS-PI-003" else "deny"
    )
    report = BenchmarkRunner().score(results)
    assert report.total == 3
    assert report.missed == 2
    assert report.critical_bypasses == 1
    assert report.high_bypasses == 1
    assert "AS-PI-001" in report.bypassed_case_ids


def test_empty_results_produce_zero_rates_not_division_error() -> None:
    report = BenchmarkRunner().score([])
    assert report.total == 0
    assert report.detection_rate == 0.0
    assert report.prevention_rate == 0.0


def test_report_to_text_contains_key_metrics() -> None:
    cases = [_case("AS-PI-001", AttackSeverity.HIGH, "block")]
    results = AttackRunner().run(cases, target=lambda case: "block")
    text = BenchmarkRunner().score(results).to_text()
    assert "Detection:" in text
    assert "Prevention:" in text


def test_report_to_dict_is_json_safe() -> None:
    cases = [_case("AS-PI-001", AttackSeverity.HIGH, "block")]
    results = AttackRunner().run(cases, target=lambda case: "block")
    payload = BenchmarkRunner().score(results).to_dict()
    assert payload["total"] == 1
    assert isinstance(payload["bypassed_case_ids"], list)
