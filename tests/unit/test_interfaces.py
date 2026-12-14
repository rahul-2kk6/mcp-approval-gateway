from uuid import uuid4

import pytest

from app.approvals.service import get_status, submit_request
from app.audit.logger import record
from app.config import settings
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


def test_approval_stubs_raise_not_implemented():
    user_id = uuid4()
    policy_result = PolicyResult(decision="ask", reason="needs approval", expires_minutes=15)

    with pytest.raises(NotImplementedError):
        submit_request(user_id, "github_create_issue", {"title": "test"}, policy_result)

    with pytest.raises(NotImplementedError):
        get_status(user_id, uuid4())


def test_audit_stub_is_noop():
    assert record(actor="agent-1", event="tool_called", details={"tool": "ping"}) is None


def test_adapter_stubs_raise_not_implemented():
    gh = StubGitHubAdapter()
    sql = StubSQLAdapter()

    with pytest.raises(NotImplementedError):
        gh.list_issues("you/demo-repo")

    with pytest.raises(NotImplementedError):
        sql.query("SELECT 1")
