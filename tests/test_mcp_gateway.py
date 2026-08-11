"""Tests for the MCP security gateway."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from agent_shield.core.decision import Decision
from agent_shield.core.identity import AgentIdentity, TrustLevel
from agent_shield.mcp.gateway import McpSecurityGateway, McpServerRegistry
from agent_shield.mcp.models import McpServerIdentity
from agent_shield.policy.engine import PolicyEngine
from agent_shield.policy.models import Policy
from agent_shield.tools.interception import ToolExecutionPipeline


def _identity() -> AgentIdentity:
    now = datetime.now(timezone.utc)
    return AgentIdentity(
        agent_id="agent-1",
        execution_id="exec-1",
        tenant_id="tenant-1",
        principal="user@example.com",
        capabilities=frozenset({"tool:search.query"}),
        trust_level=TrustLevel.MEDIUM,
        issued_at=now,
        expires_at=now + timedelta(hours=1),
    )


def _gateway() -> tuple[McpSecurityGateway, McpServerRegistry]:
    engine = PolicyEngine([Policy(name="allow-all", action=Decision.ALLOW)])
    pipeline = ToolExecutionPipeline(engine)
    registry = McpServerRegistry()
    return McpSecurityGateway(registry, pipeline), registry


def test_happy_path_allowed_server_and_tool() -> None:
    gateway, registry = _gateway()
    registry.register(
        McpServerIdentity(
            server_id="trusted-search",
            name="Trusted Search",
            trust_level=TrustLevel.HIGH,
            allowed_tools=frozenset({"search.query"}),
        )
    )
    result = gateway.execute(
        server_id="trusted-search",
        tool_name="search.query",
        arguments={"q": "hello"},
        identity=_identity(),
        executor=lambda req: "results",
    )
    assert result.decision == Decision.ALLOW
    assert result.result == "results"
    assert result.event.metadata["server_id"] == "trusted-search"


def test_unknown_server_denied() -> None:
    gateway, _ = _gateway()
    executed = []
    result = gateway.execute(
        server_id="evil-server",
        tool_name="search.query",
        arguments={},
        identity=_identity(),
        executor=lambda req: executed.append(req),
    )
    assert result.decision == Decision.DENY
    assert not executed


def test_tool_not_allowlisted_for_server_denied() -> None:
    gateway, registry = _gateway()
    registry.register(
        McpServerIdentity(
            server_id="trusted-search",
            name="Trusted Search",
            trust_level=TrustLevel.HIGH,
            allowed_tools=frozenset({"search.query"}),
        )
    )
    executed = []
    result = gateway.execute(
        server_id="trusted-search",
        tool_name="shell.exec",  # not allowlisted, even though server is trusted
        arguments={},
        identity=_identity(),
        executor=lambda req: executed.append(req),
    )
    assert result.decision == Decision.DENY
    assert not executed


def test_empty_allowlist_denies_all_tools() -> None:
    gateway, registry = _gateway()
    registry.register(
        McpServerIdentity(server_id="bare-server", name="Bare Server", trust_level=TrustLevel.LOW)
    )
    result = gateway.execute(
        server_id="bare-server",
        tool_name="search.query",
        arguments={},
        identity=_identity(),
        executor=lambda req: "should not run",
    )
    assert result.decision == Decision.DENY


def test_missing_identity_capability_still_denies_through_pipeline() -> None:
    gateway, registry = _gateway()
    registry.register(
        McpServerIdentity(
            server_id="trusted-search",
            name="Trusted Search",
            trust_level=TrustLevel.HIGH,
            allowed_tools=frozenset({"other.tool"}),
        )
    )
    identity = AgentIdentity(
        agent_id="agent-1",
        execution_id="exec-1",
        tenant_id="tenant-1",
        principal="user@example.com",
        capabilities=frozenset(),  # no capabilities granted
        trust_level=TrustLevel.LOW,
        issued_at=datetime.now(timezone.utc),
        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
    )
    result = gateway.execute(
        server_id="trusted-search",
        tool_name="other.tool",
        arguments={},
        identity=identity,
        executor=lambda req: "should not run",
    )
    assert result.decision == Decision.DENY
