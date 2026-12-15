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
from app.mcp.server import build_mcp_asgi_app, mcp_server


def test_adapter_add_comment_and_validation():
    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["method"] = request.method
        captured["path"] = request.url.path
        captured["body"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            201,
            json={
                "id": 555,
                "html_url": "https://github.com/you/demo/issues/3#issuecomment-555",
                "body": captured["body"]["body"],
                "user": {"login": "octocat"},
                "created_at": "2026-12-15T00:00:00Z",
                "updated_at": "2026-12-15T00:00:00Z",
            },
        )

    adapter = HttpxGitHubAdapter("ghp_test", transport=httpx.MockTransport(handler))
    comment = adapter.add_comment("you/demo", 3, "Looks good", request_marker="req-c1")

    assert captured["method"] == "POST"
    assert captured["path"] == "/repos/you/demo/issues/3/comments"
    assert "<!-- gateway-request:req-c1 -->" in captured["body"]["body"]
    assert comment["id"] == 555

    with pytest.raises(GitHubAdapterError, match="non-empty"):
        adapter.add_comment("you/demo", 3, "   ")


def test_adapter_close_issue_and_stale_preview_check():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(
                200,
                json={
                    "number": 3,
                    "title": "Issue 3",
                    "body": "hi",
                    "state": "open",
                    "html_url": "https://github.com/you/demo/issues/3",
                    "user": {"login": "octocat"},
                    "labels": [],
                    "updated_at": "2026-12-15T10:00:00Z",
                },
            )
        return httpx.Response(
            200,
            json={
                "number": 3,
                "title": "Issue 3",
                "body": "hi",
                "state": "closed",
                "html_url": "https://github.com/you/demo/issues/3",
                "user": {"login": "octocat"},
                "labels": [],
                "updated_at": "2026-12-15T10:05:00Z",
            },
        )

    adapter = HttpxGitHubAdapter("ghp_test", transport=httpx.MockTransport(handler))

    with pytest.raises(GitHubAdapterError, match="changed since preview"):
        adapter.close_issue("you/demo", 3, expected_updated_at="2026-12-15T09:00:00Z")

    closed = adapter.close_issue("you/demo", 3, expected_updated_at="2026-12-15T10:00:00Z")
    assert closed["state"] == "closed"


def test_comment_and_close_tools_are_held_as_pending(monkeypatch):
    build_mcp_asgi_app()
    tool_names = {tool.name for tool in asyncio.run(mcp_server.list_tools())}
    assert {"github_add_comment", "github_close_issue"}.issubset(tool_names)

    submitted: list[tuple] = []

    def fake_submit(user_id, tool, args, policy_result):
        req_id = uuid4()
        submitted.append((user_id, tool, args, policy_result))
        return SubmitResult(
            request_id=req_id,
            state="pending",
            approval_url=f"http://localhost:8000/approvals/{req_id}",
            expires_at=datetime(2027, 1, 1, 10, 15, tzinfo=UTC),
        )

    monkeypatch.setattr(tools_github, "submit_request", fake_submit)
    monkeypatch.setattr(
        tools_github,
        "get_github_adapter",
        lambda: pytest.fail("adapter must not execute when decision is ask"),
    )

    user = User(id=uuid4(), github_id="member-a", agent_token_hash="h")
    token = set_current_user(user)
    try:
        comment_res = tools_github.github_add_comment(
            repo="example/gateway-sandbox",
            number=3,
            body="Please check",
        )
        close_res = tools_github.github_close_issue(
            repo="example/gateway-sandbox",
            number=3,
        )
    finally:
        reset_current_user(token)

    assert comment_res["status"] == "pending"
    assert close_res["status"] == "pending"
    assert [c[1] for c in submitted] == ["github_add_comment", "github_close_issue"]


def test_comment_and_close_deny_unconfigured_repo():
    user = User(id=uuid4(), github_id="member-a", agent_token_hash="h")
    token = set_current_user(user)
    try:
        with pytest.raises(tools_github.ToolDeniedError):
            tools_github.github_add_comment(repo="other/repo", number=1, body="Blocked")
        with pytest.raises(tools_github.ToolDeniedError):
            tools_github.github_close_issue(repo="other/repo", number=1)
    finally:
        reset_current_user(token)
