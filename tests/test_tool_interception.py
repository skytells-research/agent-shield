"""Tests for the secure tool execution pipeline."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from agent_shield.core.decision import Decision
from agent_shield.core.identity import AgentIdentity, TrustLevel
from agent_shield.policy.engine import PolicyEngine
from agent_shield.policy.models import Policy
from agent_shield.tools.interception import ToolExecutionPipeline, ToolRequest


def _identity(**overrides: object) -> AgentIdentity:
    now = datetime.now(timezone.utc)
    defaults: dict[str, object] = dict(
        agent_id="agent-1",
        execution_id="exec-1",
        tenant_id="tenant-1",
        principal="user@example.com",
        capabilities=frozenset({"tool:email.send"}),
        trust_level=TrustLevel.MEDIUM,
        issued_at=now,
        expires_at=now + timedelta(hours=1),
    )
    defaults.update(overrides)
    return AgentIdentity(**defaults)  # type: ignore[arg-type]


def test_happy_path_allows_and_executes() -> None:
    policy = Policy(name="allow-email", action=Decision.ALLOW, resource="email.send")
    engine = PolicyEngine([policy])
    pipeline = ToolExecutionPipeline(engine)
    request = ToolRequest(tool_name="email.send", arguments={"to": "a@b.com"}, identity=_identity())

    calls = []
    result = pipeline.execute(request, executor=lambda req: calls.append(req) or "sent")

    assert result.decision == Decision.ALLOW
    assert result.result == "sent"
    assert result.executed
    assert len(calls) == 1
    assert result.event.decision == Decision.ALLOW


def test_expired_identity_denies_without_executing() -> None:
    now = datetime.now(timezone.utc)
    identity = _identity(issued_at=now - timedelta(hours=2), expires_at=now - timedelta(hours=1))
    engine = PolicyEngine([Policy(name="allow-all", action=Decision.ALLOW)])
    pipeline = ToolExecutionPipeline(engine)
    request = ToolRequest(tool_name="email.send", arguments={}, identity=identity)

    executed = []
    result = pipeline.execute(request, executor=lambda req: executed.append(req))

    assert result.decision == Decision.DENY
    assert not executed
    assert "expired" in (result.error or "")


def test_missing_capability_denies_without_executing() -> None:
    identity = _identity(capabilities=frozenset())  # no capabilities granted
    engine = PolicyEngine([Policy(name="allow-all", action=Decision.ALLOW)])
    pipeline = ToolExecutionPipeline(engine)
    request = ToolRequest(tool_name="email.send", arguments={}, identity=identity)

    executed = []
    result = pipeline.execute(request, executor=lambda req: executed.append(req))

    assert result.decision == Decision.DENY
    assert not executed
    assert "capability" in (result.error or "")


def test_policy_deny_blocks_execution() -> None:
    engine = PolicyEngine(
        [Policy(name="deny-secrets", action=Decision.DENY, data_classes=("secret",))]
    )
    pipeline = ToolExecutionPipeline(engine, capability_prefix=None)
    request = ToolRequest(
        tool_name="vault.read",
        arguments={},
        identity=_identity(capabilities=frozenset()),
        data_classification="secret",
    )

    executed = []
    result = pipeline.execute(request, executor=lambda req: executed.append(req))

    assert result.decision == Decision.DENY
    assert not executed


def test_require_approval_does_not_execute() -> None:
    engine = PolicyEngine(
        [Policy(name="require-approval", action=Decision.REQUIRE_APPROVAL, tools=("shell.exec",))]
    )
    pipeline = ToolExecutionPipeline(engine, capability_prefix=None)
    request = ToolRequest(tool_name="shell.exec", arguments={"cmd": "ls"}, identity=_identity())

    executed = []
    result = pipeline.execute(request, executor=lambda req: executed.append(req))

    assert result.decision == Decision.REQUIRE_APPROVAL
    assert not executed
    assert not result.executed


def test_malformed_request_rejected_by_validator() -> None:
    def reject_empty_args(request: ToolRequest) -> None:
        if not request.arguments:
            raise ValueError("arguments must not be empty")

    engine = PolicyEngine([Policy(name="allow-all", action=Decision.ALLOW)])
    pipeline = ToolExecutionPipeline(engine, capability_prefix=None, validators=[reject_empty_args])
    request = ToolRequest(tool_name="email.send", arguments={}, identity=_identity())

    executed = []
    result = pipeline.execute(request, executor=lambda req: executed.append(req))

    assert result.decision == Decision.DENY
    assert not executed
    assert "arguments must not be empty" in (result.error or "")


def test_executor_failure_is_recorded_not_swallowed() -> None:
    engine = PolicyEngine([Policy(name="allow-all", action=Decision.ALLOW)])
    pipeline = ToolExecutionPipeline(engine, capability_prefix=None)
    request = ToolRequest(tool_name="email.send", arguments={}, identity=_identity())

    def boom(_: ToolRequest) -> None:
        raise RuntimeError("downstream service unavailable")

    result = pipeline.execute(request, executor=boom)
    assert result.error is not None
    assert "downstream service unavailable" in result.error
    assert result.event.event_type == "tool.execution_error"


def test_agent_cannot_bypass_policy_via_forged_arguments() -> None:
    """An agent claiming a trusted destination in arguments must not override policy."""
    policy = Policy(
        name="deny-external",
        action=Decision.DENY,
        conditions={"destination": {"exists": True}},
    )
    engine = PolicyEngine([policy])
    pipeline = ToolExecutionPipeline(engine, capability_prefix=None)
    request = ToolRequest(
        tool_name="http.post",
        arguments={"destination": "trusted.internal"},  # forged claim inside arguments
        identity=_identity(),
        destination="evil.example.com",
    )

    result = pipeline.execute(request, executor=lambda req: "sent")
    # The pipeline uses request.destination (structured field), not the forged
    # argument value, so the deny-external policy must still fire.
    assert result.decision == Decision.DENY


def test_empty_tool_name_rejected() -> None:
    with pytest.raises(ValueError):
        ToolRequest(tool_name="", arguments={}, identity=_identity())


def test_non_dict_arguments_rejected() -> None:
    with pytest.raises(ValueError):
        ToolRequest(tool_name="email.send", arguments="not-a-dict", identity=_identity())  # type: ignore[arg-type]
