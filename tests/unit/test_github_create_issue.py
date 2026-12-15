import asyncio
import json
from datetime import UTC, datetime
from uuid import uuid4

import httpx
import pytest

from app.approvals.service import SubmitResult
from app.auth.tokens import reset_current_user, set_current_user
from app.db.models import User
from app.execution.adapters.github import GitHubAdapterError, HttpxGitHubAdapter
from app.mcp import tools_github
from app.mcp.schemas import ToolValidationError
from app.mcp.server import build_mcp_asgi_app, mcp_server
from app.policy.engine import PolicyResult


def test_adapter_create_issue_embeds_marker_and_normalizes():
    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["method"] = request.method
        captured["path"] = request.url.path
        captured["body"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            201,
            json={
                "number": 42,
                "title": "Bug",
                "body": captured["body"]["body"],
                "state": "open",
                "html_url": "https://github.com/you/demo/issues/42",
                "user": {"login": "octocat"},
                "labels": [],
            },
        )

    adapter = HttpxGitHubAdapter("ghp_test", transport=httpx.MockTransport(handler))
    issue = adapter.create_issue("you/demo", "  Bug  ", "Details", request_marker="req-abc")

    assert captured["method"] == "POST"
    assert captured["path"] == "/repos/you/demo/issues"
    assert captured["body"]["title"] == "Bug"
    assert "<!-- gateway-request:req-abc -->" in captured["body"]["body"]
    assert issue["number"] == 42
    assert issue["url"] == "https://github.com/you/demo/issues/42"

    with pytest.raises(GitHubAdapterError, match="non-empty"):
        adapter.create_issue("you/demo", "   ", "Details")


def test_github_create_issue_submits_pending_request_when_ask(monkeypatch):
    build_mcp_asgi_app()
    tool_names = {tool.name for tool in asyncio.run(mcp_server.list_tools())}
    assert "github_create_issue" in tool_names

    req_id = uuid4()
    expires = datetime(2027, 1, 1, 10, 15, tzinfo=UTC)
    submitted_calls: list[tuple] = []

    def fake_submit(user_id, tool, args, policy_result):
        submitted_calls.append((user_id, tool, args, policy_result))
        return SubmitResult(
            request_id=req_id,
            state="pending",
            approval_url=f"http://localhost:8000/approvals/{req_id}",
            expires_at=expires,
        )

    monkeypatch.setattr(tools_github, "submit_request", fake_submit)
    monkeypatch.setattr(
        tools_github,
        "get_github_adapter",
        lambda: pytest.fail("adapter must not be called when decision is ask"),
    )

    user = User(id=uuid4(), github_id="member-a", agent_token_hash="h")
    token = set_current_user(user)
    try:
        res = tools_github.github_create_issue(
            repo="example/gateway-sandbox",
            title="  New issue  ",
            body="hello",
        )
    finally:
        reset_current_user(token)

    assert len(submitted_calls) == 1
    assert submitted_calls[0][0] == user.id
    assert submitted_calls[0][1] == "github_create_issue"
    assert submitted_calls[0][2] == {
        "repo": "example/gateway-sandbox",
        "title": "New issue",
        "body": "hello",
    }
    assert res == {
        "status": "pending",
        "request_id": str(req_id),
        "approval_url": f"http://localhost:8000/approvals/{req_id}",
        "expires_at": expires.isoformat(),
    }


def test_github_create_issue_denies_unconfigured_repo(monkeypatch):
    monkeypatch.setattr(
        tools_github,
        "submit_request",
        lambda *_a, **_kw: pytest.fail("submit_request must not be called when denied"),
    )
    user = User(id=uuid4(), github_id="member-a", agent_token_hash="h")
    token = set_current_user(user)
    try:
        with pytest.raises(tools_github.ToolDeniedError):
            tools_github.github_create_issue(repo="other/repo", title="Blocked", body="")
        with pytest.raises(ToolValidationError):
            tools_github.github_create_issue(repo="../bad", title="Bad", body="")
    finally:
        reset_current_user(token)


def test_github_create_issue_runs_immediately_when_allow(monkeypatch):
    class FakeAdapter:
        def create_issue(self, repo: str, title: str, body: str = "", request_marker=None):
            return {"number": 99, "title": title, "body": body, "url": f"https://github.com/{repo}/issues/99"}

    monkeypatch.setattr(
        tools_github,
        "evaluate",
        lambda _tool, _args: PolicyResult(decision="allow", reason="allowed in test"),
    )
    monkeypatch.setattr(tools_github, "get_github_adapter", lambda: FakeAdapter())

    user = User(id=uuid4(), github_id="member-a", agent_token_hash="h")
    token = set_current_user(user)
    try:
        res = tools_github.github_create_issue(repo="example/gateway-sandbox", title="Direct", body="ok")
    finally:
        reset_current_user(token)

    assert res["number"] == 99
