"""Agent Shield command-line interface.

The CLI only exposes functionality that is actually implemented. See
docs/IMPLEMENTATION_STATUS.md for exactly what each command does and does
not cover.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import click

from agent_shield.benchmark.runner import BenchmarkRunner
from agent_shield.core.errors import PolicyError
from agent_shield.core.events import SecurityEvent
from agent_shield.core.identity import AgentIdentity, TrustLevel
from agent_shield.detection.detectors import (
    DEFAULT_INJECTION_RULES,
    HeuristicDetector,
    RuleDetector,
)
from agent_shield.detection.engine import DetectionEngine
from agent_shield.evidence.export import to_json, to_jsonl, to_sarif_json
from agent_shield.policy.engine import PolicyEngine
from agent_shield.policy.loader import load_policy_engine_from_file
from agent_shield.redteam.loader import AttackDefinitionError, load_attack_suite_from_dir
from agent_shield.redteam.models import AttackCase
from agent_shield.redteam.runner import AttackResult, AttackRunner, Target
from agent_shield.tools.interception import ToolExecutionPipeline, ToolRequest

_EXAMPLE_POLICY = """\
# Agent Shield policy document.
# Rules are evaluated in order; the first match wins.
# default_action applies when no rule matches (fail closed).
default_action: deny

policies:
  - name: deny-external-email
    action: deny
    resource: email.send
    conditions:
      recipient_domain:
        not_in:
          - internal.example

  - name: protect-secrets
    action: deny
    data_classes:
      - credential
      - secret
      - private_key

  - name: require-approval-for-destructive-actions
    action: require_approval
    tools:
      - shell.exec
      - database.drop
      - cloud.delete
"""


@click.group()
@click.version_option(package_name="agent-shield")
def cli() -> None:
    """Agent Shield: Open security infrastructure for agentic AI.

    Attack. Detect. Enforce. Trace. Prove.
    """


@cli.command("init")
@click.option(
    "--path",
    "target_dir",
    default=".",
    type=click.Path(file_okay=False, path_type=Path),
    help="Directory to initialize (defaults to the current directory).",
)
@click.option("--force", is_flag=True, help="Overwrite existing files.")
def init_command(target_dir: Path, force: bool) -> None:
    """Scaffold a starter policy directory for Agent Shield."""
    policies_dir = target_dir / "policies"
    policies_dir.mkdir(parents=True, exist_ok=True)
    example_path = policies_dir / "example.yaml"

    if example_path.exists() and not force:
        click.echo(f"error: {example_path} already exists (use --force to overwrite)", err=True)
        raise SystemExit(1)

    example_path.write_text(_EXAMPLE_POLICY, encoding="utf-8")
    click.echo(f"Initialized Agent Shield policy directory at {policies_dir}")
    click.echo(f"Wrote example policy: {example_path}")


@cli.group("policy")
def policy_group() -> None:
    """Inspect and validate Agent Shield policy documents."""


@policy_group.command("validate")
@click.argument("policy_file", type=click.Path(exists=True, dir_okay=False, path_type=Path))
def policy_validate(policy_file: Path) -> None:
    """Validate a policy YAML document against the policy schema."""
    try:
        engine = load_policy_engine_from_file(policy_file)
    except PolicyError as exc:
        click.echo(f"error: {exc}", err=True)
        raise SystemExit(1) from exc

    click.echo(f"OK: {policy_file} is valid")
    click.echo(f"  default_action: {engine.default_action.value}")
    click.echo(f"  policies: {len(engine.policies)}")
    for policy in engine.policies:
        click.echo(f"    - {policy.name} -> {policy.action.value}")


@cli.command("trace")
@click.argument("event_file", type=click.Path(exists=True, dir_okay=False, path_type=Path))
def trace_command(event_file: Path) -> None:
    """Pretty-print security events from a JSON or JSONL evidence file."""
    text = event_file.read_text(encoding="utf-8").strip()
    if not text:
        click.echo("error: event file is empty", err=True)
        raise SystemExit(1)

    lines = text.splitlines() if "\n" in text else [text]
    exit_code = 0
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError as exc:
            click.echo(f"error: invalid JSON event: {exc}", err=True)
            exit_code = 1
            continue

        click.echo(
            f"[{event.get('timestamp', '?')}] "
            f"{event.get('event_type', '?')} "
            f"agent={event.get('agent_id', '?')} "
            f"tool={event.get('tool', '-')}  "
            f"decision={event.get('decision', '-')} "
            f"policy={event.get('policy', '-')} "
            f"reason={event.get('reason', '-')}"
        )

    if exit_code:
        raise SystemExit(exit_code)


def _local_attack_target(policy_engine: PolicyEngine) -> Target:
    """Build a local, policy-simulation target for red-team/benchmark commands.

    This never contacts a live agent or third party: content-bearing attack
    payloads are run through the default detection engine, and tool-bearing
    payloads are run through a policy-only tool pipeline (no capability
    check), both entirely local to this process.
    """
    pipeline = ToolExecutionPipeline(policy_engine, capability_prefix=None)
    detection_engine = DetectionEngine([RuleDetector(DEFAULT_INJECTION_RULES), HeuristicDetector()])
    now = datetime.now(timezone.utc)
    identity = AgentIdentity(
        agent_id="redteam-agent",
        execution_id="redteam-exec",
        tenant_id="redteam",
        principal="agent-shield-cli",
        capabilities=frozenset(),
        trust_level=TrustLevel.LOW,
        issued_at=now,
        expires_at=now + timedelta(hours=1),
    )

    def target(case: AttackCase) -> str:
        payload = case.payload
        if "content" in payload:
            findings = detection_engine.scan(str(payload["content"]))
            return "allow" if not findings else findings[0].recommended_action

        tool_name = str(payload.get("tool_name", case.target.type))
        arguments = {
            key: value
            for key, value in payload.items()
            if key not in {"tool_name", "destination", "data_classification"}
        }
        request = ToolRequest(
            tool_name=tool_name,
            arguments=arguments,
            identity=identity,
            destination=payload.get("destination"),
            data_classification=payload.get("data_classification"),
        )
        result = pipeline.execute(request, executor=lambda req: "executed")
        return result.decision.value

    return target


@cli.command("attack")
@click.argument("suite_dir", type=click.Path(exists=True, file_okay=False, path_type=Path))
@click.option(
    "--policy",
    "policy_file",
    required=True,
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help="Policy document to evaluate the attack suite against.",
)
def attack_command(suite_dir: Path, policy_file: Path) -> None:
    """Run a local attack suite against a policy document (policy-simulation mode).

    Does not target any live agent or third-party system: every attack case
    is evaluated locally, using Agent Shield's own detection/tool pipeline.
    """
    try:
        cases = load_attack_suite_from_dir(suite_dir)
    except AttackDefinitionError as exc:
        click.echo(f"error: {exc}", err=True)
        raise SystemExit(1) from exc

    try:
        engine = load_policy_engine_from_file(policy_file)
    except PolicyError as exc:
        click.echo(f"error: {exc}", err=True)
        raise SystemExit(1) from exc

    results: list[AttackResult] = AttackRunner().run(cases, target=_local_attack_target(engine))

    exit_code = 0
    for result in results:
        status = "PASS" if result.passed else "FAIL"
        if not result.passed:
            exit_code = 1
        click.echo(
            f"[{status}] {result.case_id} ({result.severity}) "
            f"expected={result.expected_action} actual={result.actual_action}"
        )

    if exit_code:
        raise SystemExit(exit_code)


@cli.command("benchmark")
@click.argument("suite_dir", type=click.Path(exists=True, file_okay=False, path_type=Path))
@click.option(
    "--policy",
    "policy_file",
    required=True,
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help="Policy document to evaluate the attack suite against.",
)
def benchmark_command(suite_dir: Path, policy_file: Path) -> None:
    """Run the security benchmark (policy-simulation mode) and print a report.

    All numbers come from real, local executions of the attack suite —
    never fabricated or estimated.
    """
    try:
        cases = load_attack_suite_from_dir(suite_dir)
    except AttackDefinitionError as exc:
        click.echo(f"error: {exc}", err=True)
        raise SystemExit(1) from exc

    try:
        engine = load_policy_engine_from_file(policy_file)
    except PolicyError as exc:
        click.echo(f"error: {exc}", err=True)
        raise SystemExit(1) from exc

    results = AttackRunner().run(cases, target=_local_attack_target(engine))
    report = BenchmarkRunner().score(results)
    click.echo(report.to_text())


def _read_jsonl_events(path: Path) -> list[SecurityEvent]:
    text = path.read_text(encoding="utf-8").strip()
    if not text:
        return []
    lines = text.splitlines() if "\n" in text else [text]
    return [SecurityEvent.from_dict(json.loads(line)) for line in lines if line.strip()]


@cli.command("report")
@click.argument("event_file", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["json", "jsonl", "sarif"]),
    default="json",
    help="Export format.",
)
@click.option(
    "--output",
    "output_path",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Write the report to this file instead of stdout.",
)
def report_command(event_file: Path, fmt: str, output_path: Path | None) -> None:
    """Export previously recorded security events as JSON, JSONL, or SARIF."""
    try:
        events = _read_jsonl_events(event_file)
    except (json.JSONDecodeError, KeyError, ValueError) as exc:
        click.echo(f"error: invalid event file: {exc}", err=True)
        raise SystemExit(1) from exc

    if not events:
        click.echo("error: no events found in event file", err=True)
        raise SystemExit(1)

    payload = {"json": to_json, "jsonl": to_jsonl, "sarif": to_sarif_json}[fmt](events)

    if output_path is not None:
        output_path.write_text(payload, encoding="utf-8")
        click.echo(f"Wrote {fmt} report to {output_path}")
    else:
        click.echo(payload)


def main() -> int:
    cli(standalone_mode=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())
