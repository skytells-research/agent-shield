"""Tests for framework integration adapters."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from agent_shield.core.decision import Decision
from agent_shield.core.identity import AgentIdentity, TrustLevel
from agent_shield.integrations.langchain import LangChainToolAdapter
from agent_shield.integrations.openai_compatible import OpenAIFunctionCall, OpenAIToolAdapter
from agent_shield.policy.engine import PolicyEngine
from agent_shield.policy.models import Policy
from agent_shield.tools.interception import ToolExecutionPipeline


def _identity(capabilities: frozenset[str] = frozenset({"tool:search.query"})) -> AgentIdentity:
    now = datetime.now(timezone.utc)
    return AgentIdentity(
        agent_id="agent-1",
        execution_id="exec-1",
        tenant_id="tenant-1",
        principal="user@example.com",
        capabilities=capabilities,
        trust_level=TrustLevel.MEDIUM,
        issued_at=now,
        expires_at=now + timedelta(hours=1),
    )


def _pipeline() -> ToolExecutionPipeline:
    engine = PolicyEngine([Policy(name="allow-all", action=Decision.ALLOW)])
    return ToolExecutionPipeline(engine)


def test_openai_adapter_happy_path() -> None:
    adapter = OpenAIToolAdapter(_pipeline(), _identity(), {"search.query": lambda req: "results"})
    call = OpenAIFunctionCall(name="search.query", arguments='{"q": "hello"}')
    result = adapter.handle_function_call(call)
    assert result.decision == Decision.ALLOW
    assert result.result == "results"


def test_openai_adapter_denies_malformed_json_arguments() -> None:
    adapter = OpenAIToolAdapter(_pipeline(), _identity(), {"search.query": lambda req: "results"})
    call = OpenAIFunctionCall(name="search.query", arguments="{not valid json")
    result = adapter.handle_function_call(call)
    assert result.decision == Decision.DENY
    assert result.result is None


def test_openai_adapter_denies_unregistered_tool() -> None:
    adapter = OpenAIToolAdapter(_pipeline(), _identity(), {})
    call = OpenAIFunctionCall(name="shell.exec", arguments="{}")
    result = adapter.handle_function_call(call)
    assert result.decision == Decision.DENY


def test_openai_adapter_denies_non_object_arguments() -> None:
    adapter = OpenAIToolAdapter(_pipeline(), _identity(), {"search.query": lambda req: "x"})
    call = OpenAIFunctionCall(name="search.query", arguments="[1, 2, 3]")
    result = adapter.handle_function_call(call)
    assert result.decision == Decision.DENY


class _FakeLangChainTool:
    name = "search.query"

    def run(self, tool_input: object) -> str:
        return f"ran with {tool_input}"


def test_langchain_adapter_happy_path() -> None:
    adapter = LangChainToolAdapter(_pipeline(), _identity(), _FakeLangChainTool())
    result = adapter.invoke({"q": "hello"})
    assert result.decision == Decision.ALLOW
    assert "ran with" in str(result.result)


def test_langchain_adapter_rejects_incompatible_tool() -> None:
    import pytest

    class NotATool:
        pass

    with pytest.raises(TypeError):
        LangChainToolAdapter(_pipeline(), _identity(), NotATool())  # type: ignore[arg-type]


def test_langchain_adapter_denies_without_capability() -> None:
    adapter = LangChainToolAdapter(
        _pipeline(), _identity(capabilities=frozenset()), _FakeLangChainTool()
    )
    result = adapter.invoke({"q": "hello"})
    assert result.decision == Decision.DENY
