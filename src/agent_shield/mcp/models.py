"""MCP (Model Context Protocol) security models.

An MCP server is never trusted by default. Registration in an
:class:`McpServerRegistry` is the only way a server's tools can be
reached, and even then only the tools explicitly allowlisted for that
server are reachable.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from agent_shield.core.identity import TrustLevel


@dataclass(frozen=True)
class McpServerIdentity:
    """Identity and trust configuration for a single MCP server.

    Attributes:
        server_id: Stable identifier for the server.
        name: Human-readable name.
        trust_level: Coarse trust classification for this server.
        allowed_tools: Explicit tool allowlist. An empty set means no tools
            are reachable through this server (fail closed) — it does not
            mean "all tools allowed".
    """

    server_id: str
    name: str
    trust_level: TrustLevel
    allowed_tools: frozenset[str] = field(default_factory=frozenset)

    def __post_init__(self) -> None:
        if not self.server_id.strip():
            raise ValueError("McpServerIdentity.server_id must be non-empty")

    def allows_tool(self, tool_name: str) -> bool:
        return tool_name in self.allowed_tools


@dataclass(frozen=True)
class McpToolDescriptor:
    """A tool as *declared* by an MCP server.

    Server-declared descriptors (name, description, declared capabilities)
    are attacker-influenceable metadata and must never be trusted for
    authorization on their own — they are informational only. Authorization
    is always derived from :class:`McpServerIdentity.allowed_tools` and the
    requesting :class:`~agent_shield.core.identity.AgentIdentity`.
    """

    name: str
    server_id: str
    description: str = ""
    declared_capabilities: frozenset[str] = field(default_factory=frozenset)
