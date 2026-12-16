import json

import httpx
import pytest

from app.execution.adapters.github import GitHubAdapterError, HttpxGitHubAdapter
from app.execution.reconcile import reconcile_unknown_request
from app.execution.runner import execute_with_state_machine


def test_find_by_marker_matches_issue_and_ignores_prs():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/repos/you/demo/issues"
        return httpx.Response(
            200,
            json=[
                {
                    "number": 10,
                    "title": "PR with marker",
                    "body": "<!-- gateway-request:req-1 -->",
                    "state": "open",
                    "html_url": "https://github.com/you/demo/pull/10",
                    "pull_request": {},
                },
                {
                    "number": 11,
                    "title": "Other issue",
                    "body": "nothing here",
                    "state": "open",
                    "html_url": "https://github.com/you/demo/issues/11",
                },
                {
                    "number": 12,
                    "title": "Created issue",
                    "body": "Details\n\n<!-- gateway-request:req-1 -->",
                    "state": "open",
                    "html_url": "https://github.com/you/demo/issues/12",
                    "user": {"login": "octocat"},
                    "labels": [],
                },
            ],
        )

    adapter = HttpxGitHubAdapter("ghp_test", transport=httpx.MockTransport(handler))
    found = adapter.find_by_marker("you/demo", "req-1")
    assert found is not None
    assert found["number"] == 12
    assert adapter.find_by_marker("you/demo", "req-missing") is None

    with pytest.raises(GitHubAdapterError, match="non-empty"):
        adapter.find_by_marker("you/demo", "   ")


def test_created_issue_found_after_fake_timeout():
    created_issues: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            payload = json.loads(request.content.decode("utf-8"))
            created_issues.append(
                {
                    "number": 77,
                    "title": payload["title"],
                    "body": payload["body"],
                    "state": "open",
                    "html_url": "https://github.com/you/demo/issues/77",
                    "user": {"login": "octocat"},
                    "labels": [],
                }
            )
            raise TimeoutError("simulated network timeout after issue creation")

        return httpx.Response(200, json=created_issues)

    adapter = HttpxGitHubAdapter("ghp_test", transport=httpx.MockTransport(handler))
    args = {"repo": "you/demo", "title": "Timed out issue", "body": "Body"}

    outcome = execute_with_state_machine(
        current_state="approved",
        tool="github_create_issue",
        args=args,
        github=adapter,
        request_marker="req-timeout-77",
    )
    assert outcome.state == "unknown"

    reconciled = reconcile_unknown_request(
        tool="github_create_issue",
        args=args,
        request_marker="req-timeout-77",
        github=adapter,
    )
    assert reconciled.state == "succeeded"
    assert reconciled.result is not None
    assert reconciled.result["number"] == 77


def test_reconcile_marks_failed_when_marker_not_found():
    adapter = HttpxGitHubAdapter(
        "ghp_test",
        transport=httpx.MockTransport(lambda _req: httpx.Response(200, json=[])),
    )
    reconciled = reconcile_unknown_request(
        tool="github_create_issue",
        args={"repo": "you/demo", "title": "Lost", "body": ""},
        request_marker="req-missing",
        github=adapter,
    )
    assert reconciled.state == "failed"
    assert reconciled.error is not None
