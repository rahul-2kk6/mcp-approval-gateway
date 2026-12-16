from typing import Any
from uuid import UUID

from app.approvals.service import RequestNotFoundError, get_status
from app.audit.logger import record
from app.auth.tokens import get_current_user
from app.mcp.schemas import validate_tool_args
from app.mcp.server import mcp_server
from app.policy.engine import evaluate


@mcp_server.tool()
def get_request_status(request_id: str) -> dict[str, Any]:
    """Check the status and result of one of your own pending or completed requests."""
    validated = validate_tool_args("get_request_status", {"request_id": request_id})
    policy = evaluate("get_request_status", validated)
    if policy.decision == "deny":
        raise PermissionError(policy.reason)

    user = get_current_user()
    if user is None:
        raise PermissionError("Authenticated user context is required")

    req_uuid = UUID(validated["request_id"])
    try:
        status = get_status(user.id, req_uuid)
    except RequestNotFoundError:
        record(
            actor=user.github_id,
            event="status_not_found",
            request_id=req_uuid,
            details={"tool": "get_request_status"},
        )
        raise

    record(
        actor=user.github_id,
        event="tool_executed",
        request_id=status.request_id,
        details={"tool": "get_request_status", "state": status.state},
    )
    return {
        "request_id": str(status.request_id),
        "tool": status.tool,
        "state": status.state,
        "decision": status.decision,
        "expires_at": status.expires_at.isoformat() if status.expires_at else None,
        "result": status.result,
    }
