# MCP Security

Agent Shield treats MCP (Model Context Protocol) as a first-class security
boundary:

```
Agent -> Agent Shield -> MCP Security Gateway -> MCP Server -> Tool
```

## Server trust

Servers must be explicitly registered. Unknown servers are always denied
— there is no implicit trust.

```python
from agent_shield.mcp import McpServerIdentity, McpServerRegistry
from agent_shield.core.identity import TrustLevel

registry = McpServerRegistry()
registry.register(
    McpServerIdentity(
        server_id="internal-search",
        name="Internal Search",
        trust_level=TrustLevel.HIGH,
        allowed_tools=frozenset({"search.query"}),
    )
)
```

An empty `allowed_tools` set means **no tools are reachable** through that
server — it does not mean "all tools allowed".

## Tool execution

```python
from agent_shield.mcp import McpSecurityGateway

gateway = McpSecurityGateway(registry, pipeline)
result = gateway.execute(
    server_id="internal-search",
    tool_name="search.query",
    arguments={"q": "hello"},
    identity=identity,
    executor=lambda req: "results",
)
```

Server-declared tool metadata (`McpToolDescriptor`: name, description,
declared capabilities) is informational only and is never used to
authorize a call — authorization always comes from the explicit
`allowed_tools` allowlist plus the requesting `AgentIdentity`'s
capabilities.
