"""Framework/vendor adapters.

Adapters translate a specific framework's tool-call representation into an
Agent Shield :class:`~agent_shield.tools.interception.ToolRequest` and run
it through the security pipeline. Adapters must depend on
``core``/``policy``/``tools`` — never the other way around — and must not
introduce a hard dependency on any proprietary Skytells service.
"""

from agent_shield.integrations.langchain import LangChainCompatibleTool, LangChainToolAdapter
from agent_shield.integrations.openai_compatible import OpenAIFunctionCall, OpenAIToolAdapter

__all__ = [
    "OpenAIFunctionCall",
    "OpenAIToolAdapter",
    "LangChainCompatibleTool",
    "LangChainToolAdapter",
]
