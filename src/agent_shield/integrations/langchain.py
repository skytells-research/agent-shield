"""Adapter for LangChain-style tools.

No hard dependency on the ``langchain`` package: this adapter accepts any
object satisfying the duck-typed subset of LangChain's ``BaseTool``
interface (a ``name`` attribute and a ``run(tool_input)`` method), so it
also works with LangChain-compatible forks and lightweight test doubles.
"""

from __future__ import annotations

from typing import Any, Protocol, runtime_checkable

from agent_shield.core.identity import AgentIdentity
from agent_shield.tools.interception import ToolExecutionPipeline, ToolExecutionResult, ToolRequest


@runtime_checkable
class LangChainCompatibleTool(Protocol):
    name: str

    def run(self, tool_input: Any) -> Any: ...


class LangChainToolAdapter:
    """Wraps a single LangChain-compatible tool with the tool security pipeline."""

    def __init__(
        self,
        pipeline: ToolExecutionPipeline,
        identity: AgentIdentity,
        tool: LangChainCompatibleTool,
    ) -> None:
        if not hasattr(tool, "name") or not hasattr(tool, "run"):
            raise TypeError(
                "tool must expose 'name' and 'run' attributes (LangChain BaseTool interface)"
            )
        self._pipeline = pipeline
        self._identity = identity
        self._tool = tool

    def invoke(
        self,
        tool_input: dict[str, Any],
        *,
        resource: str | None = None,
        destination: str | None = None,
        data_classification: str | None = None,
    ) -> ToolExecutionResult:
        """Run ``tool_input`` through the pipeline before ever calling ``tool.run``."""

        def executor(request: ToolRequest) -> Any:
            return self._tool.run(request.arguments)

        request = ToolRequest(
            tool_name=self._tool.name,
            arguments=tool_input,
            identity=self._identity,
            resource=resource,
            destination=destination,
            data_classification=data_classification,
        )
        return self._pipeline.execute(request, executor)
