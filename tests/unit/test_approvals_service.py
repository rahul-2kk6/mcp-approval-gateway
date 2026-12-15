from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker

import app.approvals.service as approval_service
from app.approvals.service import (
    RequestNotFoundError,
    compute_args_hash,
    get_status,
    submit_request,
)
from app.auth.tokens import reset_current_user, set_current_user
from app.db.base import Base
from app.db.models import ToolRequest, User
from app.mcp import tools_github
from app.policy.engine import PolicyResult


def _setup_db(tmp_path: Path):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'approvals.db'}")
    Base.metadata.create_all(engine)
    return engine


def test_compute_args_hash_is_canonical_and_scoped():
    user_a = uuid4()
    user_b = uuid4()

    hash_1 = compute_args_hash(user_a, "github_create_issue", {"a": 1, "b": {"x": 10, "y": 20}})
    hash_2 = compute_args_hash(user_a, "github_create_issue", {"b": {"y": 20, "x": 10}, "a": 1})
    hash_other_tool = compute_args_hash(user_a, "github_add_comment", {"a": 1, "b": {"x": 10, "y": 20}})
    hash_other_user = compute_args_hash(user_b, "github_create_issue", {"a": 1, "b": {"x": 10, "y": 20}})

    assert len(hash_1) == 64
    assert hash_1 == hash_2
    assert hash_1 != hash_other_tool
    assert hash_1 != hash_other_user


def test_duplicate_pending_calls_return_single_request_id(tmp_path: Path):
    engine = _setup_db(tmp_path)
    user_id = uuid4()
    now = datetime(2026, 12, 22, 10, 0, tzinfo=UTC)
    policy = PolicyResult(decision="ask", reason="ask", policy_version=2, expires_minutes=15)

    with Session(engine) as db:
        db.add(User(id=user_id, github_id="hasini"))
        db.commit()

        first = submit_request(
            user_id,
            "github_create_issue",
            {"repo": "Hasini101106/gateway-sandbox", "title": "Bug", "body": "Details"},
            policy,
            db=db,
            now=now,
        )
        second = submit_request(
            user_id,
            "github_create_issue",
            {"body": "Details", "title": "Bug", "repo": "Hasini101106/gateway-sandbox"},
            policy,
            db=db,
            now=now + timedelta(minutes=2),
        )

        assert first.state == "pending"
        assert first.approval_url == f"http://localhost:8000/approvals/{first.request_id}"
        assert second.request_id == first.request_id
        assert second.approval_url == first.approval_url

        rows = db.scalars(select(ToolRequest).where(ToolRequest.user_id == user_id)).all()
        assert len(rows) == 1
        assert rows[0].policy_version == 2
    engine.dispose()


def test_different_args_or_users_create_separate_requests(tmp_path: Path):
    engine = _setup_db(tmp_path)
    user_a = uuid4()
    user_b = uuid4()
    policy = PolicyResult(decision="ask", reason="ask", expires_minutes=15)

    with Session(engine) as db:
        db.add_all([User(id=user_a, github_id="user-a"), User(id=user_b, github_id="user-b")])
        db.commit()

        req_a1 = submit_request(user_a, "github_create_issue", {"title": "One"}, policy, db=db)
        req_a2 = submit_request(user_a, "github_create_issue", {"title": "Two"}, policy, db=db)
        req_b1 = submit_request(user_b, "github_create_issue", {"title": "One"}, policy, db=db)

        assert len({req_a1.request_id, req_a2.request_id, req_b1.request_id}) == 3
    engine.dispose()


def test_expired_pending_request_is_not_reused(tmp_path: Path):
    engine = _setup_db(tmp_path)
    user_id = uuid4()
    start = datetime(2026, 12, 22, 10, 0, tzinfo=UTC)
    policy = PolicyResult(decision="ask", reason="ask", expires_minutes=10)

    with Session(engine) as db:
        db.add(User(id=user_id, github_id="hasini"))
        db.commit()

        first = submit_request(
            user_id,
            "github_close_issue",
            {"repo": "Hasini101106/gateway-sandbox", "number": 3},
            policy,
            db=db,
            now=start,
        )
        second = submit_request(
            user_id,
            "github_close_issue",
            {"repo": "Hasini101106/gateway-sandbox", "number": 3},
            policy,
            db=db,
            now=start + timedelta(minutes=11),
        )

        assert second.request_id != first.request_id
        expired_status = get_status(user_id, first.request_id, db=db, now=start + timedelta(minutes=11))
        assert expired_status.state == "expired"
    engine.dispose()


def test_get_status_hides_other_users_requests_and_tracks_expiry(tmp_path: Path):
    engine = _setup_db(tmp_path)
    owner = uuid4()
    intruder = uuid4()
    start = datetime(2026, 12, 22, 10, 0, tzinfo=UTC)
    policy = PolicyResult(decision="ask", reason="ask", expires_minutes=5)

    with Session(engine) as db:
        db.add_all([User(id=owner, github_id="owner"), User(id=intruder, github_id="intruder")])
        db.commit()

        submitted = submit_request(
            owner,
            "github_add_comment",
            {"repo": "Hasini101106/gateway-sandbox", "number": 1, "body": "ok"},
            policy,
            db=db,
            now=start,
        )

        with pytest.raises(RequestNotFoundError):
            get_status(intruder, submitted.request_id, db=db, now=start)

        with pytest.raises(RequestNotFoundError):
            get_status(owner, uuid4(), db=db, now=start)

        active = get_status(owner, submitted.request_id, db=db, now=start + timedelta(minutes=2))
        assert active.state == "pending"
        assert active.tool == "github_add_comment"

        expired = get_status(owner, submitted.request_id, db=db, now=start + timedelta(minutes=6))
        assert expired.state == "expired"
    engine.dispose()


def test_allow_and_deny_decisions_persist_expected_initial_states(tmp_path: Path):
    engine = _setup_db(tmp_path)
    user_id = uuid4()

    with Session(engine) as db:
        db.add(User(id=user_id, github_id="hasini"))
        db.commit()

        allowed = submit_request(
            user_id,
            "github_list_issues",
            {"repo": "Hasini101106/gateway-sandbox"},
            PolicyResult(decision="allow", reason="allowed"),
            db=db,
        )
        denied = submit_request(
            user_id,
            "github_create_issue",
            {"repo": "other/repo", "title": "bad"},
            PolicyResult(decision="deny", reason="denied"),
            db=db,
        )

        assert allowed.state == "approved"
        assert allowed.approval_url is None
        assert allowed.expires_at is None
        assert denied.state == "denied"
        assert denied.approval_url is None
        assert denied.expires_at is None
    engine.dispose()


def test_mcp_create_issue_deduplicates_via_real_submit_request(tmp_path: Path, monkeypatch):
    engine = _setup_db(tmp_path)
    test_session_local = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    monkeypatch.setattr(approval_service, "SessionLocal", test_session_local)
    monkeypatch.setattr(
        tools_github,
        "evaluate",
        lambda _tool, _args: PolicyResult(decision="ask", reason="ask", expires_minutes=15),
    )

    user = User(id=uuid4(), github_id="hasini", agent_token_hash="tok")
    with test_session_local() as db:
        db.add(user)
        db.commit()

    ctx = set_current_user(user)
    try:
        first = tools_github.github_create_issue(repo="example/gateway-sandbox", title="Hi", body="Body")
        second = tools_github.github_create_issue(repo="example/gateway-sandbox", title="Hi", body="Body")
    finally:
        reset_current_user(ctx)

    assert first["status"] == "pending"
    assert second["request_id"] == first["request_id"]
    engine.dispose()
