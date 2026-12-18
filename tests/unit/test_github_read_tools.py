import asyncio
from uuid import uuid4

import httpx
import pytest

from app.auth.tokens import reset_current_user, set_current_user
from app.db.models import User
from app.execution.adapters.github import GitHubAdapterError, HttpxGitHubAdapter
from app.mcp import tools_github
from app.mcp.server import build_mcp_asgi_app, mcp_server


def test_list_issues_filters_prs_and_normalizes():
    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["auth"] = request.headers.get("authorization")
        captured["path"] = request.url.path
        captured["params"] = dict(request.url.params)
        return httpx.Response(
            200,
            json=[
                {
                    "number": 1,
                    "title": "Real issue",
                    "state": "open",
                    "html_url": "https://github.com/you/demo/issues/1",
                    "user": {"login": "octocat"},
                    "labels": [{"name": "bug"}],
                    "created_at": "2026-12-15T00:00:00Z",
                    "updated_at": "2026-12-15T01:00:00Z",
                },
                {
                    "number": 2,
                    "title": "Pull request",
                    "state": "open",
                    "html_url": "https://github.com/you/demo/pull/2",
                    "pull_request": {"url": "https://api.github.com/repos/you/demo/pulls/2"},
                },
            ],
        )

    adapter = HttpxGitHubAdapter("ghp_test", transport=httpx.MockTransport(handler))
    issues = adapter.list_issues("you/demo", state="open", limit=10)

    assert captured["auth"] == "Bearer ghp_test"
    assert captured["path"] == "/repos/you/demo/issues"
    assert captured["params"] == {"state": "open", "per_page": "10"}
    assert len(issues) == 1
    assert issues[0]["number"] == 1
    assert issues[0]["title"] == "Real issue"
    assert issues[0]["labels"] == ["bug"]


def test_get_issue_returns_body_and_handles_errors():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/issues/1"):
            return httpx.Response(
                200,
                json={
                    "number": 1,
                    "title": "Sandbox bug",
                    "body": "Details here",
                    "state": "open",
                    "html_url": "https://github.com/you/demo/issues/1",
                    "user": {"login": "octocat"},
                    "labels": [],
                },
            )
        return httpx.Response(404, json={"message": "Not Found"})

    adapter = HttpxGitHubAdapter("ghp_test", transport=httpx.MockTransport(handler))
    issue = adapter.get_issue("you/demo", 1)
    assert issue["number"] == 1
    assert issue["body"] == "Details here"

    with pytest.raises(GitHubAdapterError, match="404"):
        adapter.get_issue("you/demo", 999)


def test_adapter_validates_inputs_and_token():
    with pytest.raises(GitHubAdapterError, match="GITHUB_TOKEN"):
        HttpxGitHubAdapter("")

    adapter = HttpxGitHubAdapter("ghp_test", transport=httpx.MockTransport(lambda _: httpx.Response(200)))
    with pytest.raises(GitHubAdapterError, match="Invalid repository"):
        adapter.list_issues("../secret")
    with pytest.raises(GitHubAdapterError, match="Invalid issue state"):
        adapter.list_issues("you/demo", state="invalid")
    with pytest.raises(GitHubAdapterError, match="limit"):
        adapter.list_issues("you/demo", limit=0)
    with pytest.raises(GitHubAdapterError, match="Issue number"):
        adapter.get_issue("you/demo", 0)


def test_mcp_github_read_tools_registered_and_audited(monkeypatch):
    build_mcp_asgi_app()
    tool_names = {tool.name for tool in asyncio.run(mcp_server.list_tools())}
    assert {"github_list_issues", "github_get_issue"}.issubset(tool_names)

    events: list[tuple[str, str, dict]] = []

    class FakeAdapter:
        def list_issues(self, repo: str, state: str = "open", limit: int = 20):
            return [{"number": 7, "title": f"Issue in {repo}", "state": state}]

        def get_issue(self, repo: str, number: int):
            return {"number": number, "title": "Found", "body": "hello"}

    monkeypatch.setattr(tools_github, "get_github_adapter", lambda: FakeAdapter())
    monkeypatch.setattr(
        tools_github,
        "record",
        lambda actor, event, details=None, request_id=None: events.append((actor, event, details or {})),
    )

    user = User(id=uuid4(), github_id="tester-a", agent_token_hash="h")
    token = set_current_user(user)
    try:
        listed = tools_github.github_list_issues(repo="example/gateway-sandbox", state="open", limit=5)
        fetched = tools_github.github_get_issue(repo="example/gateway-sandbox", number=7)
    finally:
        reset_current_user(token)

    assert listed == [{"number": 7, "title": "Issue in example/gateway-sandbox", "state": "open"}]
    assert fetched["number"] == 7
    assert events == [
        (
            "tester-a",
            "tool_executed",
            {"tool": "github_list_issues", "repo": "example/gateway-sandbox", "state": "open", "limit": 5},
        ),
        (
            "tester-a",
            "tool_executed",
            {"tool": "github_get_issue", "repo": "example/gateway-sandbox", "number": 7},
        ),
    ]
