"""Adapter for OpenAI-compatible function/tool calling.

No dependency on the ``openai`` package is required: this adapter only
deals with the plain function-call shape (``name`` + JSON ``arguments``
string) common to OpenAI-compatible chat completion APIs.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from agent_shield.core.decision import Decision
from agent_shield.core.events import SecurityEvent
from agent_shield.core.identity import AgentIdentity
from agent_shield.tools.interception import (
    Executor,
    ToolExecutionPipeline,
    ToolExecutionResult,
    ToolRequest,
)


@dataclass(frozen=True)
class OpenAIFunctionCall:
    """The minimal shape of an OpenAI-compatible function/tool call."""

    name: str
    arguments: str  # raw JSON string, as returned by the API


class OpenAIToolAdapter:
    """Routes OpenAI-compatible function calls through the tool security pipeline."""

    def __init__(
        self,
        pipeline: ToolExecutionPipeline,
        identity: AgentIdentity,
        executors: dict[str, Executor],
    ) -> None:
        self._pipeline = pipeline
        self._identity = identity
        self._executors = executors

    def handle_function_call(
        self,
        call: OpenAIFunctionCall,
        *,
        resource: str | None = None,
        destination: str | None = None,
        data_classification: str | None = None,
    ) -> ToolExecutionResult:
        """Parse and execute a single function call through the security pipeline.

        Fails closed (denies without executing) on malformed JSON arguments
        or an unregistered tool name — an agent cannot bypass the pipeline
        by requesting a tool that was never wired up to an executor.
        """
        try:
            arguments = json.loads(call.arguments) if call.arguments else {}
        except json.JSONDecodeError as exc:
            event = SecurityEvent(
                event_type="tool.request",
                decision=Decision.DENY,
                tool=call.name,
                reason=f"malformed function-call arguments: {exc}",
                agent_id=self._identity.agent_id,
                execution_id=self._identity.execution_id,
                tenant_id=self._identity.tenant_id,
            )
            return ToolExecutionResult(decision=Decision.DENY, event=event, error=str(exc))

        if not isinstance(arguments, dict):
            event = SecurityEvent(
                event_type="tool.request",
                decision=Decision.DENY,
                tool=call.name,
                reason="function-call arguments must decode to a JSON object",
                agent_id=self._identity.agent_id,
                execution_id=self._identity.execution_id,
                tenant_id=self._identity.tenant_id,
            )
            return ToolExecutionResult(
                decision=Decision.DENY, event=event, error="arguments not an object"
            )

        executor = self._executors.get(call.name)
        if executor is None:
            event = SecurityEvent(
                event_type="tool.request",
                decision=Decision.DENY,
                tool=call.name,
                reason=f"no executor registered for tool '{call.name}'",
                agent_id=self._identity.agent_id,
                execution_id=self._identity.execution_id,
                tenant_id=self._identity.tenant_id,
            )
            return ToolExecutionResult(
                decision=Decision.DENY, event=event, error=f"no executor for '{call.name}'"
            )

        request = ToolRequest(
            tool_name=call.name,
            arguments=arguments,
            identity=self._identity,
            resource=resource,
            destination=destination,
            data_classification=data_classification,
        )
        return self._pipeline.execute(request, executor)
