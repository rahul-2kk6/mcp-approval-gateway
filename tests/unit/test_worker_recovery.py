from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.approvals.service import decide_request, submit_request
from app.db.base import Base
from app.db.models import ToolRequest, User
from app.execution.adapters.github import GitHubAdapterError
from app.execution.worker import (
    expire_stale_pending,
    reconcile_unknown_requests,
    recover_stale_executing,
    run_cycle,
)
from app.policy.engine import PolicyResult


class FakeReconcileGitHubAdapter:
    """Fake GitHub adapter tracking create_issue vs find_by_marker calls."""

    def __init__(
        self,
        *,
        existing_by_marker: dict[str, dict[str, Any]] | None = None,
        fail_find: Exception | None = None,
    ) -> None:
        self.existing_by_marker = existing_by_marker or {}
        self.fail_find = fail_find
        self.create_calls: list[dict[str, Any]] = []
        self.find_calls: list[tuple[str, str]] = []

    def list_issues(self, repo: str, state: str = "open", limit: int = 20) -> list[dict[str, Any]]:
        raise NotImplementedError

    def get_issue(self, repo: str, number: int) -> dict[str, Any]:
        raise NotImplementedError

    def create_issue(
        self,
        repo: str,
        title: str,
        body: str = "",
        request_marker: str | None = None,
    ) -> dict[str, Any]:
        self.create_calls.append({"repo": repo, "title": title, "request_marker": request_marker})
        return {"number": 999, "url": f"https://github.com/{repo}/issues/999"}

    def add_comment(
        self,
        repo: str,
        number: int,
        body: str,
        request_marker: str | None = None,
    ) -> dict[str, Any]:
        raise NotImplementedError

    def close_issue(self, repo: str, number: int) -> dict[str, Any]:
        raise NotImplementedError

    def find_by_marker(self, repo: str, marker: str) -> dict[str, Any] | None:
        self.find_calls.append((repo, marker))
        if self.fail_find is not None:
            raise self.fail_find
        return self.existing_by_marker.get(marker)


def _setup_db(tmp_path: Path):
    engine = create_engine(
        f"sqlite+pysqlite:///{tmp_path / 'recovery.db'}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def _policy_v1(_tool: str, _args: dict[str, Any]) -> PolicyResult:
    return PolicyResult(decision="ask", reason="ask", policy_version=1, expires_minutes=15)


def test_expire_stale_pending_sweeps_only_expired_requests(tmp_path: Path):
    engine, session_local = _setup_db(tmp_path)
    start = datetime(2027, 1, 8, 12, 0, tzinfo=UTC)

    with session_local() as db:
        user = User(id=uuid4(), github_id="hasini")
        db.add(user)
        db.commit()

        old_req = submit_request(
            user.id,
            "github_create_issue",
            {"repo": "Hasini101106/gateway-sandbox", "title": "Old", "body": "old"},
            PolicyResult(decision="ask", reason="ask", expires_minutes=5),
            db=db,
            now=start,
        )
        fresh_req = submit_request(
            user.id,
            "github_create_issue",
            {"repo": "Hasini101106/gateway-sandbox", "title": "Fresh", "body": "fresh"},
            PolicyResult(decision="ask", reason="ask", expires_minutes=30),
            db=db,
            now=start,
        )

    expired = expire_stale_pending(
        session_factory=session_local,
        now=start + timedelta(minutes=10),
    )
    assert expired == 1

    with session_local() as db:
        assert db.get(ToolRequest, old_req.request_id).state == "expired"
        assert db.get(ToolRequest, fresh_req.request_id).state == "pending"
    engine.dispose()


def test_restart_recovery_finds_already_created_issue_without_recreating(tmp_path: Path):
    engine, session_local = _setup_db(tmp_path)

    with session_local() as db:
        user = User(id=uuid4(), github_id="hasini")
        db.add(user)
        db.commit()

        submitted = submit_request(
            user.id,
            "github_create_issue",
            {"repo": "Hasini101106/gateway-sandbox", "title": "Crash after create", "body": "hi"},
            _policy_v1("github_create_issue", {}),
            db=db,
        )
        decide_request(user.id, submitted.request_id, "approve", db=db)

        # Simulate worker claiming and crashing after GitHub already created the issue.
        row = db.get(ToolRequest, submitted.request_id)
        assert row is not None
        row.state = "executing"
        db.commit()

    recovered = recover_stale_executing(session_factory=session_local)
    assert recovered == 1

    adapter = FakeReconcileGitHubAdapter(
        existing_by_marker={
            str(submitted.request_id): {
                "number": 77,
                "title": "Crash after create",
                "state": "open",
                "url": "https://github.com/Hasini101106/gateway-sandbox/issues/77",
            }
        }
    )
    stats = run_cycle(
        session_factory=session_local,
        github_factory=lambda: adapter,
        policy_evaluator=_policy_v1,
    )
    assert stats.executed == 0
    assert stats.reconciled == 1
    assert adapter.create_calls == []
    assert adapter.find_calls == [("Hasini101106/gateway-sandbox", str(submitted.request_id))]

    with session_local() as db:
        row = db.get(ToolRequest, submitted.request_id)
        assert row is not None
        assert row.state == "succeeded"
        assert row.result_json["number"] == 77
    engine.dispose()


def test_restart_recovery_marks_missing_marker_or_unsupported_tool_failed(tmp_path: Path):
    engine, session_local = _setup_db(tmp_path)

    with session_local() as db:
        user = User(id=uuid4(), github_id="hasini")
        db.add(user)
        db.commit()

        req_create = submit_request(
            user.id,
            "github_create_issue",
            {"repo": "Hasini101106/gateway-sandbox", "title": "Crash before create", "body": "hi"},
            _policy_v1("github_create_issue", {}),
            db=db,
        )
        req_comment = submit_request(
            user.id,
            "github_add_comment",
            {"repo": "Hasini101106/gateway-sandbox", "number": 1, "body": "hi"},
            _policy_v1("github_add_comment", {}),
            db=db,
        )
        for req_id in (req_create.request_id, req_comment.request_id):
            decide_request(user.id, req_id, "approve", db=db)
            row = db.get(ToolRequest, req_id)
            assert row is not None
            row.state = "executing"
        db.commit()

    assert recover_stale_executing(session_factory=session_local) == 2

    adapter = FakeReconcileGitHubAdapter()
    reconciled = reconcile_unknown_requests(
        session_factory=session_local,
        github_factory=lambda: adapter,
    )
    assert reconciled == 2
    assert adapter.create_calls == []

    with session_local() as db:
        assert db.get(ToolRequest, req_create.request_id).state == "failed"
        assert db.get(ToolRequest, req_comment.request_id).state == "failed"
    engine.dispose()


def test_transient_reconcile_error_keeps_unknown_until_github_recovers(tmp_path: Path):
    engine, session_local = _setup_db(tmp_path)

    with session_local() as db:
        user = User(id=uuid4(), github_id="hasini")
        db.add(user)
        db.commit()

        submitted = submit_request(
            user.id,
            "github_create_issue",
            {"repo": "Hasini101106/gateway-sandbox", "title": "Retry reconcile", "body": "hi"},
            _policy_v1("github_create_issue", {}),
            db=db,
        )
        row = db.get(ToolRequest, submitted.request_id)
        assert row is not None
        row.state = "unknown"
        db.commit()

    failing_adapter = FakeReconcileGitHubAdapter(fail_find=GitHubAdapterError("GitHub 503"))
    assert reconcile_unknown_requests(
        session_factory=session_local,
        github_factory=lambda: failing_adapter,
    ) == 0

    with session_local() as db:
        assert db.get(ToolRequest, submitted.request_id).state == "unknown"

    healthy_adapter = FakeReconcileGitHubAdapter(
        existing_by_marker={
            str(submitted.request_id): {
                "number": 88,
                "url": "https://github.com/Hasini101106/gateway-sandbox/issues/88",
            }
        }
    )
    assert reconcile_unknown_requests(
        session_factory=session_local,
        github_factory=lambda: healthy_adapter,
    ) == 1

    with session_local() as db:
        assert db.get(ToolRequest, submitted.request_id).state == "succeeded"
    engine.dispose()
