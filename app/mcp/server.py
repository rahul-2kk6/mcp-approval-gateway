from urllib.parse import urlparse

from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings

from app.config import settings

mcp_server = MCPServer("mcp-approval-gateway")


def build_transport_security() -> TransportSecuritySettings:
    """Allow local development hosts plus the configured HTTPS BASE_URL and ALLOWED_HOSTS."""
    allowed_hosts: list[str] = [
        "127.0.0.1",
        "127.0.0.1:*",
        "localhost",
        "localhost:*",
        "[::1]",
        "[::1]:*",
    ]
    allowed_origins: list[str] = [
        "http://127.0.0.1",
        "http://127.0.0.1:*",
        "https://127.0.0.1",
        "https://127.0.0.1:*",
        "http://localhost",
        "http://localhost:*",
        "https://localhost",
        "https://localhost:*",
    ]

    parsed = urlparse(settings.base_url)
    if parsed.netloc and parsed.netloc not in allowed_hosts:
        allowed_hosts.append(parsed.netloc)
        if parsed.hostname and ":" not in parsed.netloc:
            allowed_hosts.append(f"{parsed.hostname}:*")
    if parsed.scheme and parsed.netloc:
        origin = f"{parsed.scheme}://{parsed.netloc}"
        if origin not in allowed_origins:
            allowed_origins.append(origin)

    for raw_host in settings.allowed_hosts.split(","):
        host = raw_host.strip()
        if not host:
            continue
        if host not in allowed_hosts:
            allowed_hosts.append(host)
        bare = host.removesuffix(":*")
        https_origin = f"https://{bare}"
        if https_origin not in allowed_origins:
            allowed_origins.append(https_origin)

    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=allowed_hosts,
        allowed_origins=allowed_origins,
    )


def build_mcp_asgi_app():
    """Return the Streamable HTTP ASGI app mounted at /mcp without redirects."""
    # Import tool modules so their @mcp_server.tool() registrations run before serving.
    import app.mcp.tools_github
    import app.mcp.tools_sql
    import app.mcp.tools_status  # noqa: F401

    return mcp_server.streamable_http_app(
        streamable_http_path="/mcp",
        transport_security=build_transport_security(),
    )
