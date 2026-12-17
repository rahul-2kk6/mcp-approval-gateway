from mcp.server.mcpserver import MCPServer

mcp_server = MCPServer("mcp-approval-gateway")


def build_mcp_asgi_app():
    """Return the Streamable HTTP ASGI app mounted at /mcp without redirects."""
    # Import tool modules so their @mcp_server.tool() registrations run before serving.
    import app.mcp.tools_github  # noqa: F401
    import app.mcp.tools_sql  # noqa: F401
    import app.mcp.tools_sql
    import app.mcp.tools_status  # noqa: F401

    return mcp_server.streamable_http_app(streamable_http_path="/mcp")
