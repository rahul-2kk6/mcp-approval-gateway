from typing import Any

from app.approvals.service import submit_request
from app.audit.logger import record
from app.auth.tokens import get_current_user
from app.config import settings
from app.execution.adapters.base import SQLAdapter
from app.execution.adapters.sql import PsycopgSQLAdapter
from app.mcp.schemas import validate_tool_args
from app.mcp.server import mcp_server
from app.policy.engine import evaluate


def get_sql_adapter() -> SQLAdapter:
    """Build the configured SQL adapter."""
    return PsycopgSQLAdapter(
        read_url=settings.demo_db_read_url,
        write_url=settings.demo_db_write_url,
    )


def _current_actor() -> str:
    user = get_current_user()
    return user.github_id if user is not None else "anonymous"


def _require_current_user():
    user = get_current_user()
    if user is None:
        raise PermissionError("Authenticated user context is required")
    return user


@mcp_server.tool()
def db_query(sql: str) -> dict[str, Any]:
    """Run a single read-only SELECT query on the demo database."""
    validated = validate_tool_args("db_query", {"sql": sql})
    policy = evaluate("db_query", validated)
    actor = _current_actor()

    if policy.decision == "deny":
        record(
            actor=actor,
            event="tool_denied",
            details={"tool": "db_query", "reason": policy.reason},
        )
        raise PermissionError(policy.reason)

    rows = get_sql_adapter().query(validated["sql"])
    record(
        actor=actor,
        event="tool_executed",
        details={"tool": "db_query", "row_count": len(rows)},
    )
    return {"rows": rows, "count": len(rows)}


@mcp_server.tool()
def db_execute(sql: str) -> dict[str, Any]:
    """Execute a single SQL mutation (policy-gated; held as pending when 'ask')."""
    validated = validate_tool_args("db_execute", {"sql": sql})
    policy = evaluate("db_execute", validated)
    actor = _current_actor()

    if policy.decision == "deny":
        record(
            actor=actor,
            event="tool_denied",
            details={"tool": "db_execute", "reason": policy.reason, **validated},
        )
        raise PermissionError(policy.reason)

    if policy.decision == "ask":
        user = _require_current_user()
        submitted = submit_request(user.id, "db_execute", validated, policy)
        record(
            actor=actor,
            event="tool_pending",
            request_id=submitted.request_id,
            details={"tool": "db_execute", "reason": policy.reason},
        )
        return {
            "status": submitted.state,
            "request_id": str(submitted.request_id),
            "approval_url": submitted.approval_url,
            "expires_at": submitted.expires_at.isoformat() if submitted.expires_at else None,
        }

    result = get_sql_adapter().execute(validated["sql"])
    record(
        actor=actor,
        event="tool_executed",
        details={"tool": "db_execute", "rowcount": result.get("rowcount")},
    )
    return result
