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
    adapter = get_github_adapter()
    issues = adapter.list_issues(
        repo=validated["repo"],
        state=validated["state"],
        limit=validated["limit"],
    )
    record(
        actor=_current_actor(),
        event="tool_executed",
        details={"tool": "github_list_issues", **validated},
    )
    return issues


@mcp_server.tool()
def github_get_issue(repo: str, number: int) -> dict[str, Any]:
    """Get details for a single GitHub issue."""
    validated = validate_tool_args("github_get_issue", {"repo": repo, "number": number})
    adapter = get_github_adapter()
    issue = adapter.get_issue(repo=validated["repo"], number=validated["number"])
    record(
        actor=_current_actor(),
        event="tool_executed",
        details={"tool": "github_get_issue", **validated},
    )
    return issue


@mcp_server.tool()
def github_create_issue(repo: str, title: str, body: str = "") -> dict[str, Any]:
    """Create a GitHub issue (policy-gated; submits for human approval when 'ask')."""
    validated = validate_tool_args(
        "github_create_issue",
        {"repo": repo, "title": title, "body": body},
    )
    policy = evaluate("github_create_issue", validated)
    actor = _current_actor()

    if policy.decision == "deny":
        record(
            actor=actor,
            event="tool_denied",
            details={"tool": "github_create_issue", "reason": policy.reason, **validated},
        )
        raise ToolDeniedError(policy.reason)

    if policy.decision == "ask":
        user = _require_current_user()
        submitted = submit_request(user.id, "github_create_issue", validated, policy)
        record(
            actor=actor,
            event="tool_pending",
            request_id=submitted.request_id,
            details={"tool": "github_create_issue", "reason": policy.reason},
        )
        return {
            "status": submitted.state,
            "request_id": str(submitted.request_id),
            "approval_url": submitted.approval_url,
            "expires_at": submitted.expires_at.isoformat() if submitted.expires_at else None,
        }

    adapter = get_github_adapter()
    issue = adapter.create_issue(
        repo=validated["repo"],
        title=validated["title"],
        body=validated["body"],
    )
    record(
        actor=actor,
        event="tool_executed",
        details={"tool": "github_create_issue", "repo": validated["repo"], "number": issue.get("number")},
    )
    return issue
