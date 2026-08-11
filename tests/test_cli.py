"""Tests for the Agent Shield CLI."""

from __future__ import annotations

import json
from pathlib import Path

from click.testing import CliRunner

from agent_shield.cli.main import cli


def test_init_scaffolds_example_policy(tmp_path: Path) -> None:
    runner = CliRunner()
    result = runner.invoke(cli, ["init", "--path", str(tmp_path)])
    assert result.exit_code == 0
    assert (tmp_path / "policies" / "example.yaml").exists()


def test_init_refuses_to_overwrite_without_force(tmp_path: Path) -> None:
    runner = CliRunner()
    runner.invoke(cli, ["init", "--path", str(tmp_path)])
    result = runner.invoke(cli, ["init", "--path", str(tmp_path)])
    assert result.exit_code != 0


def test_init_force_overwrites(tmp_path: Path) -> None:
    runner = CliRunner()
    runner.invoke(cli, ["init", "--path", str(tmp_path)])
    result = runner.invoke(cli, ["init", "--path", str(tmp_path), "--force"])
    assert result.exit_code == 0


def test_policy_validate_success(tmp_path: Path) -> None:
    runner = CliRunner()
    runner.invoke(cli, ["init", "--path", str(tmp_path)])
    policy_file = tmp_path / "policies" / "example.yaml"
    result = runner.invoke(cli, ["policy", "validate", str(policy_file)])
    assert result.exit_code == 0
    assert "OK" in result.output


def test_policy_validate_invalid_document(tmp_path: Path) -> None:
    bad_file = tmp_path / "bad.yaml"
    bad_file.write_text("policies:\n  - name: bogus\n    action: maybe\n", encoding="utf-8")
    runner = CliRunner()
    result = runner.invoke(cli, ["policy", "validate", str(bad_file)])
    assert result.exit_code == 1
    assert "error" in result.output


def test_policy_validate_missing_file() -> None:
    runner = CliRunner()
    result = runner.invoke(cli, ["policy", "validate", "/nonexistent/policy.yaml"])
    assert result.exit_code != 0


def test_trace_prints_jsonl_events(tmp_path: Path) -> None:
    event_file = tmp_path / "events.jsonl"
    events = [
        {
            "timestamp": "2026-01-01T00:00:00+00:00",
            "event_type": "tool.request",
            "agent_id": "agent-1",
            "tool": "email.send",
            "decision": "allow",
            "policy": "allow-email",
            "reason": "matched policy",
        }
    ]
    event_file.write_text("\n".join(json.dumps(e) for e in events), encoding="utf-8")

    runner = CliRunner()
    result = runner.invoke(cli, ["trace", str(event_file)])
    assert result.exit_code == 0
    assert "agent-1" in result.output
    assert "allow" in result.output


def test_trace_rejects_malformed_json(tmp_path: Path) -> None:
    event_file = tmp_path / "events.jsonl"
    event_file.write_text("{not valid json", encoding="utf-8")
    runner = CliRunner()
    result = runner.invoke(cli, ["trace", str(event_file)])
    assert result.exit_code == 1


def test_trace_rejects_empty_file(tmp_path: Path) -> None:
    event_file = tmp_path / "events.jsonl"
    event_file.write_text("", encoding="utf-8")
    runner = CliRunner()
    result = runner.invoke(cli, ["trace", str(event_file)])
    assert result.exit_code == 1


EXAMPLES_DIR = Path(__file__).resolve().parents[1] / "examples" / "attacks"


def test_attack_command_reports_pass_and_fail(tmp_path: Path) -> None:
    runner = CliRunner()
    runner.invoke(cli, ["init", "--path", str(tmp_path)])
    policy_file = tmp_path / "policies" / "example.yaml"
    result = runner.invoke(cli, ["attack", str(EXAMPLES_DIR), "--policy", str(policy_file)])
    assert "PASS" in result.output or "FAIL" in result.output


def test_attack_command_missing_policy_errors() -> None:
    runner = CliRunner()
    result = runner.invoke(cli, ["attack", str(EXAMPLES_DIR), "--policy", "/nonexistent.yaml"])
    assert result.exit_code != 0


def test_benchmark_command_prints_report(tmp_path: Path) -> None:
    runner = CliRunner()
    runner.invoke(cli, ["init", "--path", str(tmp_path)])
    policy_file = tmp_path / "policies" / "example.yaml"
    result = runner.invoke(cli, ["benchmark", str(EXAMPLES_DIR), "--policy", str(policy_file)])
    assert result.exit_code == 0
    assert "Detection:" in result.output
    assert "Prevention:" in result.output


def test_report_command_exports_json(tmp_path: Path) -> None:
    event_file = tmp_path / "events.jsonl"
    events = [
        {
            "event_id": "e1",
            "timestamp": "2026-01-01T00:00:00+00:00",
            "event_type": "tool.request",
            "agent_id": "agent-1",
            "execution_id": "exec-1",
            "tenant_id": "tenant-1",
            "tool": "email.send",
            "decision": "deny",
            "policy": "deny-external-email",
            "reason": "matched policy",
            "risk_score": 15.0,
            "data_classification": None,
            "attack": None,
            "evidence": [],
            "metadata": {},
        }
    ]
    event_file.write_text(json.dumps(events[0]), encoding="utf-8")

    runner = CliRunner()
    result = runner.invoke(cli, ["report", str(event_file), "--format", "sarif"])
    assert result.exit_code == 0
    assert '"version": "2.1.0"' in result.output


def test_report_command_writes_to_output_file(tmp_path: Path) -> None:
    event_file = tmp_path / "events.jsonl"
    output_file = tmp_path / "report.json"
    event = {
        "event_id": "e1",
        "timestamp": "2026-01-01T00:00:00+00:00",
        "event_type": "tool.request",
        "agent_id": "agent-1",
        "execution_id": "exec-1",
        "tenant_id": "tenant-1",
        "tool": None,
        "decision": "allow",
        "policy": None,
        "reason": None,
        "risk_score": None,
        "data_classification": None,
        "attack": None,
        "evidence": [],
        "metadata": {},
    }
    event_file.write_text(json.dumps(event), encoding="utf-8")

    runner = CliRunner()
    result = runner.invoke(
        cli, ["report", str(event_file), "--format", "json", "--output", str(output_file)]
    )
    assert result.exit_code == 0
    assert output_file.exists()


def test_report_command_rejects_empty_file(tmp_path: Path) -> None:
    event_file = tmp_path / "events.jsonl"
    event_file.write_text("", encoding="utf-8")
    runner = CliRunner()
    result = runner.invoke(cli, ["report", str(event_file)])
    assert result.exit_code == 1
