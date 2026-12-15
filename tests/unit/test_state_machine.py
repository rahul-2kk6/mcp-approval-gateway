from typing import Any

import pytest

from app.approvals.service import RequestState
from app.approvals.state_machine import (
    ALL_STATES,
    TERMINAL_STATES,
    VALID_TRANSITIONS,
    InvalidStateTransition,
    can_transition,
    initial_state_for_decision,
    transition_state,
)
from app.execution.runner import UnknownOutcomeError, execute_with_state_machine


class FakeGitHubAdapter:
    """In-memory fake GitHub adapter for testing state transitions without network calls."""

    def __init__(self, fail_with: Exception | None = None) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.fail_with = fail_with

    def list_issues(self, repo: str, state: str = "open", limit: int = 20) -> list[dict[str, Any]]:
        self.calls.append(("list_issues", {"repo": repo, "state": state, "limit": limit}))
        if self.fail_with:
            raise self.fail_with
        return [{"number": 1, "title": "Sample issue", "state": state}]

    def get_issue(self, repo: str, number: int) -> dict[str, Any]:
        self.calls.append(("get_issue", {"repo": repo, "number": number}))
        if self.fail_with:
            raise self.fail_with
        return {"number": number, "title": "Sample issue", "state": "open"}

    def create_issue(
        self,
        repo: str,
        title: str,
        body: str,
        request_marker: str | None = None,
    ) -> dict[str, Any]:
        self.calls.append(
            (
                "create_issue",
                {"repo": repo, "title": title, "body": body, "request_marker": request_marker},
            )
        )
        if self.fail_with:
            raise self.fail_with
        return {"number": 42, "url": f"https://github.com/{repo}/issues/42"}

    def add_comment(
        self,
        repo: str,
        number: int,
        body: str,
        request_marker: str | None = None,
    ) -> dict[str, Any]:
        self.calls.append(
            (
                "add_comment",
                {"repo": repo, "number": number, "body": body, "request_marker": request_marker},
            )
        )
        if self.fail_with:
            raise self.fail_with
        return {"id": 99, "body": body}

    def close_issue(self, repo: str, number: int) -> dict[str, Any]:
        self.calls.append(("close_issue", {"repo": repo, "number": number}))
        if self.fail_with:
            raise self.fail_with
        return {"number": number, "state": "closed"}

    def find_by_marker(self, repo: str, marker: str) -> dict[str, Any] | None:
        self.calls.append(("find_by_marker", {"repo": repo, "marker": marker}))
        return None


class FakeSQLAdapter:
    """In-memory fake SQL adapter for testing db_query and db_execute transitions."""

    def __init__(self, fail_with: Exception | None = None) -> None:
        self.calls: list[tuple[str, str]] = []
        self.fail_with = fail_with

    def query(self, sql: str) -> list[dict[str, Any]]:
        self.calls.append(("query", sql))
        if self.fail_with:
            raise self.fail_with
        return [{"count": 3}]

    def execute(self, sql: str) -> dict[str, Any]:
        self.calls.append(("execute", sql))
        if self.fail_with:
            raise self.fail_with
        return {"rowcount": 1}


def test_all_valid_transitions_are_accepted():
    for source, targets in VALID_TRANSITIONS.items():
        for target in targets:
            assert can_transition(source, target) is True
            assert transition_state(source, target) == target


def test_every_invalid_transition_is_refused():
    for source in ALL_STATES:
        for target in ALL_STATES:
            if target in VALID_TRANSITIONS[source]:
                continue
            assert can_transition(source, target) is False
            with pytest.raises(InvalidStateTransition):
                transition_state(source, target)


def test_terminal_states_have_no_outgoing_transitions():
    assert TERMINAL_STATES == {"denied", "rejected", "expired", "succeeded", "failed"}
    for state in TERMINAL_STATES:
        for target in ALL_STATES:
            with pytest.raises(InvalidStateTransition):
                transition_state(state, target)


def test_unknown_state_name_is_refused():
    bogus: Any = "paused"
    assert can_transition(bogus, "approved") is False
    with pytest.raises(InvalidStateTransition):
        transition_state(bogus, "approved")


def test_decision_to_initial_state_mapping():
    assert initial_state_for_decision("allow") == "approved"
    assert initial_state_for_decision("ask") == "pending"
    assert initial_state_for_decision("deny") == "denied"
    with pytest.raises(ValueError):
        initial_state_for_decision("maybe")  # type: ignore[arg-type]


def test_ask_approve_execute_flow_with_fake_github_adapter():
    gh = FakeGitHubAdapter()
    state: RequestState = initial_state_for_decision("ask")
    assert state == "pending"

    state = transition_state(state, "approved")
    outcome = execute_with_state_machine(
        current_state=state,
        tool="github_create_issue",
        args={"repo": "Hasini101106/gateway-sandbox", "title": "Bug", "body": "Details"},
        github=gh,
        request_marker="req-123",
    )

    assert outcome.state == "succeeded"
    assert outcome.result == {"number": 42, "url": "https://github.com/Hasini101106/gateway-sandbox/issues/42"}
    assert len(gh.calls) == 1
    assert gh.calls[0][1]["request_marker"] == "req-123"


def test_allow_sql_query_and_execute_with_fake_sql_adapter():
    sql = FakeSQLAdapter()
    state = initial_state_for_decision("allow")
    outcome = execute_with_state_machine(
        current_state=state,
        tool="db_query",
        args={"sql": "SELECT count(*) FROM items"},
        sql=sql,
    )

    assert outcome.state == "succeeded"
    assert outcome.result == {"rows": [{"count": 3}]}
    assert sql.calls == [("query", "SELECT count(*) FROM items")]


@pytest.mark.parametrize("blocked_state", ["received", "pending", "denied", "rejected", "expired", "succeeded", "failed", "unknown"])
def test_non_approved_states_cannot_execute(blocked_state: RequestState):
    gh = FakeGitHubAdapter()
    with pytest.raises(InvalidStateTransition):
        execute_with_state_machine(
            current_state=blocked_state,
            tool="github_close_issue",
            args={"repo": "Hasini101106/gateway-sandbox", "number": 1},
            github=gh,
        )
    assert gh.calls == []


def test_timeout_transitions_to_unknown_and_can_reconcile():
    gh = FakeGitHubAdapter(fail_with=TimeoutError("GitHub API timed out"))
    outcome = execute_with_state_machine(
        current_state="approved",
        tool="github_create_issue",
        args={"repo": "Hasini101106/gateway-sandbox", "title": "Bug", "body": "Details"},
        github=gh,
        request_marker="req-timeout",
    )

    assert outcome.state == "unknown"
    assert "timed out" in (outcome.error or "")
    assert transition_state(outcome.state, "succeeded") == "succeeded"
    assert transition_state(outcome.state, "failed") == "failed"


def test_unknown_outcome_error_and_hard_failure_states():
    gh_unknown = FakeGitHubAdapter(fail_with=UnknownOutcomeError("ambiguous response"))
    unknown_outcome = execute_with_state_machine(
        current_state="approved",
        tool="github_add_comment",
        args={"repo": "Hasini101106/gateway-sandbox", "number": 1, "body": "hi"},
        github=gh_unknown,
    )
    assert unknown_outcome.state == "unknown"

    gh_fail = FakeGitHubAdapter(fail_with=RuntimeError("404 Not Found"))
    failed_outcome = execute_with_state_machine(
        current_state="approved",
        tool="github_close_issue",
        args={"repo": "Hasini101106/gateway-sandbox", "number": 999},
        github=gh_fail,
    )
    assert failed_outcome.state == "failed"
    assert failed_outcome.error == "404 Not Found"
