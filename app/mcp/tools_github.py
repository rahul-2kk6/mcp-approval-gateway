from collections.abc import Callable
from typing import Any, Literal

from app.approvals.service import submit_request
from app.audit.logger import record
from app.auth.tokens import get_current_user
from app.config import settings
from app.execution.adapters.base import GitHubAdapter
from app.execution.adapters.github import HttpxGitHubAdapter
from app.mcp.schemas import validate_tool_args
from app.mcp.server import mcp_server
from app.policy.engine import evaluate


class ToolDeniedError(PermissionError):
    """Raised when a tool call is denied by the policy engine."""


def get_github_adapter() -> GitHubAdapter:
    """Build the configured GitHub adapter."""
    return HttpxGitHubAdapter(token=settings.github_token)


def _current_actor() -> str:
    user = get_current_user()
    return user.github_id if user is not None else "anonymous"


def _require_current_user():
    user = get_current_user()
    if user is None:
        raise PermissionError("Authenticated user context is required")
    return user


def _run_policy_gated_tool(
    tool_name: str,
    raw_args: dict[str, Any],
    execute_fn: Callable[[dict[str, Any]], dict[str, Any]],
) -> dict[str, Any]:
    validated = validate_tool_args(tool_name, raw_args)
    policy = evaluate(tool_name, validated)
    actor = _current_actor()

    if policy.decision == "deny":
        record(
            actor=actor,
            event="tool_denied",
            details={"tool": tool_name, "reason": policy.reason, **validated},
        )
        raise ToolDeniedError(policy.reason)

    if policy.decision == "ask":
        user = _require_current_user()
        submitted = submit_request(user.id, tool_name, validated, policy)
        record(
            actor=actor,
            event="tool_pending",
            request_id=submitted.request_id,
            details={"tool": tool_name, "reason": policy.reason},
        )
        return {
            "status": submitted.state,
            "request_id": str(submitted.request_id),
            "approval_url": submitted.approval_url,
            "expires_at": submitted.expires_at.isoformat() if submitted.expires_at else None,
        }

    result = execute_fn(validated)
    record(
        actor=actor,
        event="tool_executed",
        details={"tool": tool_name, "repo": validated["repo"], "number": result.get("number")},
    )
    return result


@mcp_server.tool()
def github_list_issues(
    repo: str,
    state: Literal["open", "closed", "all"] = "open",
    limit: int = 20,
) -> list[dict[str, Any]]:
    """List issues in a GitHub repository."""
    validated = validate_tool_args(
        "github_list_issues",
        {"repo": repo, "state": state, "limit": limit},
    )
    policy = evaluate("github_list_issues", validated)
    actor = _current_actor()
    if policy.decision == "deny":
        record(
            actor=actor,
            event="tool_denied",
            details={"tool": "github_list_issues", "reason": policy.reason, **validated},
        )
        raise ToolDeniedError(policy.reason)

    adapter = get_github_adapter()
    issues = adapter.list_issues(
        repo=validated["repo"],
        state=validated["state"],
        limit=validated["limit"],
    )
    record(
        actor=actor,
        event="tool_executed",
        details={"tool": "github_list_issues", **validated},
    )
    return issues


@mcp_server.tool()
def github_get_issue(repo: str, number: int) -> dict[str, Any]:
    """Get details for a single GitHub issue."""
    validated = validate_tool_args("github_get_issue", {"repo": repo, "number": number})
    policy = evaluate("github_get_issue", validated)
    actor = _current_actor()
    if policy.decision == "deny":
        record(
            actor=actor,
            event="tool_denied",
            details={"tool": "github_get_issue", "reason": policy.reason, **validated},
        )
        raise ToolDeniedError(policy.reason)

    adapter = get_github_adapter()
    issue = adapter.get_issue(repo=validated["repo"], number=validated["number"])
    record(
        actor=actor,
        event="tool_executed",
        details={"tool": "github_get_issue", **validated},
    )
    return issue


@mcp_server.tool()
def github_create_issue(repo: str, title: str, body: str = "") -> dict[str, Any]:
    """Create a GitHub issue (policy-gated; submits for human approval when 'ask')."""
    return _run_policy_gated_tool(
        "github_create_issue",
        {"repo": repo, "title": title, "body": body},
        lambda args: get_github_adapter().create_issue(
            repo=args["repo"],
            title=args["title"],
            body=args["body"],
        ),
    )


@mcp_server.tool()
def github_add_comment(repo: str, number: int, body: str) -> dict[str, Any]:
    """Add a comment to a GitHub issue (policy-gated; held as pending when 'ask')."""
    return _run_policy_gated_tool(
        "github_add_comment",
        {"repo": repo, "number": number, "body": body},
        lambda args: get_github_adapter().add_comment(
            repo=args["repo"],
            number=args["number"],
            body=args["body"],
        ),
    )


@mcp_server.tool()
def github_close_issue(repo: str, number: int) -> dict[str, Any]:
    """Close a GitHub issue (policy-gated; held as pending when 'ask')."""
    return _run_policy_gated_tool(
        "github_close_issue",
        {"repo": repo, "number": number},
        lambda args: get_github_adapter().close_issue(
            repo=args["repo"],
            number=args["number"],
        ),
    )
