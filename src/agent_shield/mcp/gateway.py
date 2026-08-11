"""The MCP Security Gateway.

Implements the boundary:

    Agent -> Agent Shield -> MCP Security Gateway -> MCP Server -> Tool

Every MCP-originated tool call must be routed through
:class:`McpSecurityGateway.execute`, which enforces server trust and tool
allowlisting *before* delegating to the underlying
:class:`~agent_shield.tools.interception.ToolExecutionPipeline` (identity,
authorization, validation, risk, policy, execution, evidence).
"""

from __future__ import annotations

from typing import Any

from agent_shield.core.decision import Decision
from agent_shield.core.events import SecurityEvent
from agent_shield.core.identity import AgentIdentity
from agent_shield.mcp.models import McpServerIdentity
from agent_shield.tools.interception import (
    Executor,
    ToolExecutionPipeline,
    ToolExecutionResult,
    ToolRequest,
)


class McpServerRegistry:
    """An explicit allowlist of trusted MCP servers. Unknown servers are denied."""

    def __init__(self) -> None:
        self._servers: dict[str, McpServerIdentity] = {}

    def register(self, server: McpServerIdentity) -> None:
        self._servers[server.server_id] = server

    def get(self, server_id: str) -> McpServerIdentity | None:
        return self._servers.get(server_id)

    def __contains__(self, server_id: str) -> bool:
        return server_id in self._servers


class McpSecurityGateway:
    """Enforces server trust and tool allowlisting ahead of tool execution."""

    def __init__(self, registry: McpServerRegistry, pipeline: ToolExecutionPipeline) -> None:
        self._registry = registry
        self._pipeline = pipeline

    def execute(
        self,
        *,
        server_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        identity: AgentIdentity,
        executor: Executor,
        destination: str | None = None,
        data_classification: str | None = None,
    ) -> ToolExecutionResult:
        """Route an MCP tool call through server trust checks, then the tool pipeline."""
        base_kwargs: dict[str, Any] = dict(
            agent_id=identity.agent_id,
            execution_id=identity.execution_id,
            tenant_id=identity.tenant_id,
            tool=tool_name,
        )

        server = self._registry.get(server_id)
        if server is None:
            event = SecurityEvent(
                event_type="mcp.request",
                decision=Decision.DENY,
                reason=f"unknown/untrusted MCP server '{server_id}'",
                metadata={"server_id": server_id},
                **base_kwargs,
            )
            return ToolExecutionResult(
                decision=Decision.DENY, event=event, error=f"unknown MCP server '{server_id}'"
            )

        if not server.allows_tool(tool_name):
            event = SecurityEvent(
                event_type="mcp.request",
                decision=Decision.DENY,
                reason=f"tool '{tool_name}' not allowlisted for server '{server_id}'",
                metadata={"server_id": server_id, "server_trust": server.trust_level.value},
                **base_kwargs,
            )
            return ToolExecutionResult(
                decision=Decision.DENY,
                event=event,
                error=f"tool '{tool_name}' not allowlisted for server '{server_id}'",
            )

        request = ToolRequest(
            tool_name=tool_name,
            arguments=arguments,
            identity=identity,
            resource=f"mcp:{server_id}:{tool_name}",
            destination=destination,
            data_classification=data_classification,
        )
        result = self._pipeline.execute(request, executor)
        # Tag the resulting evidence with the MCP server it came from without
        # trusting anything the server itself declared about the tool.
        tagged_event = SecurityEvent(
            event_type=result.event.event_type,
            decision=result.event.decision,
            policy=result.event.policy,
            risk_score=result.event.risk_score,
            data_classification=result.event.data_classification,
            reason=result.event.reason,
            metadata={
                **result.event.metadata,
                "server_id": server_id,
                "server_trust": server.trust_level.value,
            },
            **base_kwargs,
        )
        return ToolExecutionResult(
            decision=result.decision, event=tagged_event, result=result.result, error=result.error
        )
