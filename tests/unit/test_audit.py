import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker

from app.approvals.service import decide_request, submit_request
from app.audit.logger import (
    GENESIS_HASH,
    REDACTED,
    append_audit_event,
    record,
    verify_audit_chain,
)
from app.config import settings
from app.db.base import Base
from app.db.models import AuditEvent, User
from app.execution.worker import run_once
from app.policy.engine import PolicyResult


def _setup_audit_db(tmp_path: Path):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'audit.db'}")
    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def test_planted_secrets_are_absent_from_audit_events(tmp_path: Path, monkeypatch):
    engine, session_local = _setup_audit_db(tmp_path)
    planted_pat = "github_pat_11AAABBBCCCDDD_SUPERSECRET999"
    planted_agent_tok = "agw_planted_agent_secret_xyz123"
    planted_config_secret = "configured_runtime_secret_value_777"
    planted_db_pw = "super_db_password_42"
    planted_inline_pw = "inline_secret_password_88"

    monkeypatch.setattr(settings, "github_token", planted_config_secret)

    with session_local() as db:
        record(
            actor="alice",
            event="tool_failed",
            details={
                "tool": "github_create_issue",
                "repo": "Hasini101106/gateway-sandbox",
                "token": "raw-token-value",
                "headers": {
                    "Authorization": f"Bearer {planted_agent_tok}",
                    "Cookie": "agw_session=signed-cookie-secret",
                },
                "body": f"Leak {planted_pat} and {planted_config_secret}",
                "dsn": f"postgresql+psycopg://gateway:{planted_db_pw}@db:5432/gateway",
                "error": f"connect failed password={planted_inline_pw}",
                "nested": [{"api_key": "k_live_123456", "safe": "visible"}],
            },
            db=db,
        )

        stored = db.scalar(select(AuditEvent))
        assert stored is not None
        serialized = json.dumps(stored.details_redacted)

        for secret in (
            planted_pat,
            planted_agent_tok,
            planted_config_secret,
            planted_db_pw,
            planted_inline_pw,
            "raw-token-value",
            "signed-cookie-secret",
            "k_live_123456",
        ):
            assert secret not in serialized
            assert secret not in stored.actor
            assert secret not in stored.event

        assert stored.details_redacted["tool"] == "github_create_issue"
        assert stored.details_redacted["repo"] == "Hasini101106/gateway-sandbox"
        assert stored.details_redacted["token"] == REDACTED
        assert stored.details_redacted["nested"][0]["safe"] == "visible"
    engine.dispose()


def test_audit_hash_chain_links_events_and_writes_external_anchor(tmp_path: Path):
    engine, session_local = _setup_audit_db(tmp_path)
    anchor_file = tmp_path / "audit.head"
    t0 = datetime(2027, 1, 12, 9, 0, tzinfo=UTC)

    with session_local() as db:
        e1 = append_audit_event(
            db,
            actor="alice",
            event="request_pending",
            details={"tool": "github_create_issue"},
            at=t0,
            anchor_path=anchor_file,
        )
        e2 = append_audit_event(
            db,
            actor="alice",
            event="request_approved",
            details={"tool": "github_create_issue"},
            at=t0 + timedelta(seconds=5),
            anchor_path=anchor_file,
        )
        e3 = append_audit_event(
            db,
            actor="worker",
            event="request_succeeded",
            details={"number": 12},
            at=t0 + timedelta(seconds=10),
            anchor_path=anchor_file,
        )

        assert e1.prev_hash == GENESIS_HASH
        assert e2.prev_hash == e1.hash
        assert e3.prev_hash == e2.hash
        assert anchor_file.read_text(encoding="utf-8").strip() == e3.hash

        verified = verify_audit_chain(db, expected_latest_hash=e3.hash)
        assert verified.ok is True
        assert verified.event_count == 3
        assert verified.latest_hash == e3.hash

        mismatch = verify_audit_chain(db, expected_latest_hash="f" * 64)
        assert mismatch.ok is False
    engine.dispose()


def test_audit_chain_detects_edited_or_deleted_events(tmp_path: Path):
    engine, session_local = _setup_audit_db(tmp_path)

    with session_local() as db:
        e1 = append_audit_event(db, actor="alice", event="e1", details={"n": 1})
        e2 = append_audit_event(db, actor="alice", event="e2", details={"n": 2})
        e3 = append_audit_event(db, actor="alice", event="e3", details={"n": 3})

        assert verify_audit_chain(db).ok is True

        # Tamper with middle event details.
        row2 = db.get(AuditEvent, e2.seq)
        assert row2 is not None
        row2.details_redacted = {"n": 999}
        db.commit()

        tampered = verify_audit_chain(db)
        assert tampered.ok is False
        assert f"seq={e2.seq}" in (tampered.error or "")

        # Restore row2 and delete row1 to test chain-break detection.
        row2.details_redacted = {"n": 2}
        db.commit()
        assert verify_audit_chain(db).ok is True

        row1 = db.get(AuditEvent, e1.seq)
        assert row1 is not None
        db.delete(row1)
        db.commit()

        broken = verify_audit_chain(db)
        assert broken.ok is False
        assert f"seq={e2.seq}" in (broken.error or "")
        assert e3.hash != GENESIS_HASH
    engine.dispose()


def test_end_to_end_approval_and_worker_produce_verifiable_audit_chain(tmp_path: Path):
    engine, session_local = _setup_audit_db(tmp_path)

    class FakeGH:
        def create_issue(self, repo: str, title: str, body: str = "", request_marker=None):
            return {"number": 55, "url": f"https://github.com/{repo}/issues/55"}

    with session_local() as db:
        user = User(id=uuid4(), github_id="hasini")
        db.add(user)
        db.commit()

        policy = PolicyResult(decision="ask", reason="ask", policy_version=1, expires_minutes=15)
        submitted = submit_request(
            user.id,
            "github_create_issue",
            {"repo": "Hasini101106/gateway-sandbox", "title": "Audit chain", "body": "ok"},
            policy,
            db=db,
        )
        decide_request(user.id, submitted.request_id, "approve", db=db)

    processed = run_once(
        session_factory=session_local,
        github_factory=lambda: FakeGH(),  # type: ignore[arg-type]
        policy_evaluator=lambda _t, _a: PolicyResult(decision="ask", reason="ask", policy_version=1),
    )
    assert processed == 1

    with Session(engine) as db:
        events = db.scalars(select(AuditEvent).order_by(AuditEvent.seq.asc())).all()
        assert [e.event for e in events] == ["request_pending", "request_approved", "request_succeeded"]
        assert verify_audit_chain(db).ok is True
    engine.dispose()
