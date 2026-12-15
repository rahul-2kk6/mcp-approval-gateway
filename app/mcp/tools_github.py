from typing import Any, Literal

from app.audit.logger import record
from app.auth.tokens import get_current_user
from app.config import settings
from app.execution.adapters.base import GitHubAdapter
from app.execution.adapters.github import HttpxGitHubAdapter
from app.mcp.server import mcp_server


def get_github_adapter() -> GitHubAdapter:
    """Build the configured GitHub adapter."""
    return HttpxGitHubAdapter(token=settings.github_token)


def _current_actor() -> str:
    user = get_current_user()
    return user.github_id if user is not None else "anonymous"


@mcp_server.tool()
def github_list_issues(
    repo: str,
    state: Literal["open", "closed", "all"] = "open",
    limit: int = 20,
) -> list[dict[str, Any]]:
    """List issues in a GitHub repository."""
    adapter = get_github_adapter()
    issues = adapter.list_issues(repo=repo, state=state, limit=limit)
    record(
        actor=_current_actor(),
        event="tool_executed",
        details={"tool": "github_list_issues", "repo": repo, "state": state, "limit": limit},
    )
    return issues


@mcp_server.tool()
def github_get_issue(repo: str, number: int) -> dict[str, Any]:
    """Get details for a single GitHub issue."""
    adapter = get_github_adapter()
    issue = adapter.get_issue(repo=repo, number=number)
    record(
        actor=_current_actor(),
        event="tool_executed",
        details={"tool": "github_get_issue", "repo": repo, "number": number},
    )
    return issue
