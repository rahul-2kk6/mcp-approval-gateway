from uuid import uuid4

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.approvals.service import (
    RequestStatus,
    SubmitResult,
    get_status,
    submit_request,
)
from app.audit.logger import record, verify_audit_chain
from app.config import settings
from app.db.base import Base
from app.db.models import Approval, AuditEvent, ToolRequest, User
from app.execution.adapters.github import StubGitHubAdapter
from app.execution.adapters.sql import StubSQLAdapter
from app.policy.engine import PolicyResult, evaluate


def test_settings_defaults():
    assert settings.base_url == "http://localhost:8000"
    assert settings.policy_path == "app/policy/rules.yaml"


def test_db_model_tables_registered():
    assert User.__tablename__ == "users"
    assert ToolRequest.__tablename__ == "tool_requests"
    assert Approval.__tablename__ == "approvals"
    assert AuditEvent.__tablename__ == "audit_events"


def test_policy_stub_fails_closed():
    result = evaluate("github_create_issue", {"repo": "you/demo-repo"})
    assert isinstance(result, PolicyResult)
    assert result.decision == "deny"


def test_approval_service_contract_returns_submit_and_status(tmp_path):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'contract.db'}")
    Base.metadata.create_all(engine)
    user_id = uuid4()
    policy_result = PolicyResult(decision="ask", reason="needs approval", expires_minutes=15)

    with Session(engine) as db:
        db.add(User(id=user_id, github_id="contract-user"))
        db.commit()

        submitted = submit_request(
            user_id,
            "github_create_issue",
            {"title": "test"},
            policy_result,
            db=db,
        )
        assert isinstance(submitted, SubmitResult)
        assert submitted.state == "pending"

        status = get_status(user_id, submitted.request_id, db=db)
        assert isinstance(status, RequestStatus)
        assert status.state == "pending"
    engine.dispose()


def test_audit_record_persists_and_chains(tmp_path):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'audit_contract.db'}")
    Base.metadata.create_all(engine)

    with Session(engine) as db:
        assert record(actor="agent-1", event="tool_called", details={"tool": "ping"}, db=db) is None
        result = verify_audit_chain(db)
        assert result.ok is True
        assert result.event_count == 1
    engine.dispose()


def test_adapter_stubs_raise_not_implemented():
    gh = StubGitHubAdapter()
    sql = StubSQLAdapter()

    with pytest.raises(NotImplementedError):
        gh.list_issues("you/demo-repo")

    with pytest.raises(NotImplementedError):
        sql.query("SELECT 1")
