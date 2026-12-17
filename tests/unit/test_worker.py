from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.approvals.service import decide_request, submit_request
from app.db.base import Base
from app.db.models import Approval, ToolRequest, User
from app.execution.adapters.github import HttpxGitHubAdapter
from app.execution.worker import claim_and_execute_request, run_once
from app.policy.engine import PolicyResult


class CountingGitHubAdapter:
    """Thread-safe fake GitHub adapter counting execution calls."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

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
        call = {"repo": repo, "title": title, "body": body, "request_marker": request_marker}
        self.calls.append(call)
        return {"number": 101, "url": f"https://github.com/{repo}/issues/101"}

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
        return None


def _setup_worker_db(tmp_path: Path):
    engine = create_engine(
        f"sqlite+pysqlite:///{tmp_path / 'worker.db'}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def _same_policy_v1(_tool: str, _args: dict[str, Any]) -> PolicyResult:
    return PolicyResult(decision="ask", reason="ask", policy_version=1, expires_minutes=15)


def test_worker_claims_and_executes_approved_request_once(tmp_path: Path):
    engine, session_local = _setup_worker_db(tmp_path)
    adapter = CountingGitHubAdapter()

    with session_local() as db:
        user = User(id=uuid4(), github_id="hasini")
        db.add(user)
        db.commit()

        submitted = submit_request(
            user.id,
            "github_create_issue",
            {"repo": "Hasini101106/gateway-sandbox", "title": "Worker test", "body": "Hello"},
            _same_policy_v1("github_create_issue", {}),
            db=db,
        )
        decide_request(user.id, submitted.request_id, "approve", db=db)

    processed_first = run_once(
        session_factory=session_local,
        github_factory=lambda: adapter,
        policy_evaluator=_same_policy_v1,
    )
    processed_second = run_once(
        session_factory=session_local,
        github_factory=lambda: adapter,
        policy_evaluator=_same_policy_v1,
    )

    assert processed_first == 1
    assert processed_second == 0
    assert len(adapter.calls) == 1
    assert adapter.calls[0]["request_marker"] == str(submitted.request_id)

    with session_local() as db:
        row = db.get(ToolRequest, submitted.request_id)
        assert row is not None
        assert row.state == "succeeded"
        assert row.result_json == {"number": 101, "url": "https://github.com/Hasini101106/gateway-sandbox/issues/101"}
    engine.dispose()


def test_concurrent_worker_claims_execute_strictly_once(tmp_path: Path):
    engine, session_local = _setup_worker_db(tmp_path)
    adapter = CountingGitHubAdapter()

    with session_local() as db:
        user = User(id=uuid4(), github_id="hasini")
        db.add(user)
        db.commit()

        submitted = submit_request(
            user.id,
            "github_create_issue",
            {"repo": "Hasini101106/gateway-sandbox", "title": "Race test", "body": "Once"},
            _same_policy_v1("github_create_issue", {}),
            db=db,
        )
        decide_request(user.id, submitted.request_id, "approve", db=db)

    def _claim():
        return claim_and_execute_request(
            submitted.request_id,
            session_factory=session_local,
            github_factory=lambda: adapter,
            policy_evaluator=_same_policy_v1,
        )

    with ThreadPoolExecutor(max_workers=4) as pool:
        outcomes = [pool.submit(_claim).result() for _ in range(4)]

    claimed_outcomes = [o for o in outcomes if o is not None]
    assert len(claimed_outcomes) == 1
    assert claimed_outcomes[0].state == "succeeded"
    assert len(adapter.calls) == 1
    engine.dispose()


def test_worker_refuses_tampered_args_or_approval_hash(tmp_path: Path):
    engine, session_local = _setup_worker_db(tmp_path)
    adapter = CountingGitHubAdapter()

    with session_local() as db:
        user = User(id=uuid4(), github_id="hasini")
        db.add(user)
        db.commit()

        req_tampered_args = submit_request(
            user.id,
            "github_create_issue",
            {"repo": "Hasini101106/gateway-sandbox", "title": "Safe title", "body": "ok"},
            _same_policy_v1("github_create_issue", {}),
            db=db,
        )
        decide_request(user.id, req_tampered_args.request_id, "approve", db=db)

        req_tampered_approval = submit_request(
            user.id,
            "github_create_issue",
            {"repo": "Hasini101106/gateway-sandbox", "title": "Another title", "body": "ok"},
            _same_policy_v1("github_create_issue", {}),
            db=db,
        )
        decide_request(user.id, req_tampered_approval.request_id, "approve", db=db)

        row_1 = db.get(ToolRequest, req_tampered_args.request_id)
        assert row_1 is not None
        row_1.args_json = {"repo": "evil/repo", "title": "Swapped", "body": "pwned"}

        approval_2 = db.scalar(select(Approval).where(Approval.request_id == req_tampered_approval.request_id))
        assert approval_2 is not None
        approval_2.args_hash = "0" * 64
        db.commit()

    processed = run_once(
        session_factory=session_local,
        github_factory=lambda: adapter,
        policy_evaluator=_same_policy_v1,
    )
    assert processed == 2
    assert adapter.calls == []

    with session_local() as db:
        row_1 = db.get(ToolRequest, req_tampered_args.request_id)
        row_2 = db.get(ToolRequest, req_tampered_approval.request_id)
        assert row_1 is not None and row_1.state == "failed"
        assert row_2 is not None and row_2.state == "failed"
        assert "hash mismatch" in str(row_1.result_json["error"]).lower()
        assert "hash mismatch" in str(row_2.result_json["error"]).lower()
    engine.dispose()


def test_worker_refuses_missing_approval_or_policy_downgrade_to_deny(tmp_path: Path):
    engine, session_local = _setup_worker_db(tmp_path)
    adapter = CountingGitHubAdapter()

    with session_local() as db:
        user = User(id=uuid4(), github_id="hasini")
        db.add(user)
        db.commit()

        unapproved = submit_request(
            user.id,
            "github_create_issue",
            {"repo": "Hasini101106/gateway-sandbox", "title": "Bypassed", "body": "no"},
            _same_policy_v1("github_create_issue", {}),
            db=db,
        )
        # Simulate someone flipping state directly in DB without an Approval row.
        row_unapproved = db.get(ToolRequest, unapproved.request_id)
        assert row_unapproved is not None
        row_unapproved.state = "approved"
        db.commit()

        policy_changed = submit_request(
            user.id,
            "github_create_issue",
            {"repo": "Hasini101106/gateway-sandbox", "title": "Policy changed", "body": "no"},
            _same_policy_v1("github_create_issue", {}),
            db=db,
        )
        decide_request(user.id, policy_changed.request_id, "approve", db=db)

    out_1 = claim_and_execute_request(
        unapproved.request_id,
        session_factory=session_local,
        github_factory=lambda: adapter,
        policy_evaluator=_same_policy_v1,
    )
    out_2 = claim_and_execute_request(
        policy_changed.request_id,
        session_factory=session_local,
        github_factory=lambda: adapter,
        policy_evaluator=lambda _t, _a: PolicyResult(decision="deny", reason="now denied", policy_version=2),
    )

    assert out_1 is not None and out_1.state == "failed"
    assert out_2 is not None and out_2.state == "failed"
    assert adapter.calls == []
    engine.dispose()


def test_worker_marks_httpx_timeout_as_unknown(tmp_path: Path):
    engine, session_local = _setup_worker_db(tmp_path)

    def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    timeout_adapter = HttpxGitHubAdapter(
        "ghp_test",
        transport=httpx.MockTransport(timeout_handler),
    )

    with session_local() as db:
        user = User(id=uuid4(), github_id="hasini")
        db.add(user)
        db.commit()

        submitted = submit_request(
            user.id,
            "github_create_issue",
            {"repo": "Hasini101106/gateway-sandbox", "title": "Timeout test", "body": "wait"},
            _same_policy_v1("github_create_issue", {}),
            db=db,
        )
        decide_request(user.id, submitted.request_id, "approve", db=db)

    outcome = claim_and_execute_request(
        submitted.request_id,
        session_factory=session_local,
        github_factory=lambda: timeout_adapter,
        policy_evaluator=_same_policy_v1,
    )

    assert outcome is not None
    assert outcome.state == "unknown"

    with session_local() as db:
        row = db.get(ToolRequest, submitted.request_id)
        assert row is not None
        assert row.state == "unknown"
    engine.dispose()
