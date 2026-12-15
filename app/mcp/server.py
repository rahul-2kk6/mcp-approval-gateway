from mcp.server.mcpserver import MCPServer

mcp_server = MCPServer("mcp-approval-gateway")


def build_mcp_asgi_app():
    """Return the Streamable HTTP ASGI app mounted at /mcp without redirects."""
    return mcp_server.streamable_http_app(streamable_http_path="/mcp")
