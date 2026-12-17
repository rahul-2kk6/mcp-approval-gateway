import hmac
import logging
import time
from collections.abc import Callable
from typing import Any
from uuid import UUID

from sqlalchemy import select, update
from sqlalchemy.orm import Session, sessionmaker

from app.approvals.service import compute_args_hash
from app.approvals.state_machine import transition_state
from app.audit.logger import record
from app.config import settings
from app.db.models import Approval, ToolRequest
from app.db.session import SessionLocal
from app.execution.adapters.base import GitHubAdapter, SQLAdapter
from app.execution.adapters.github import HttpxGitHubAdapter
from app.execution.adapters.sql import StubSQLAdapter
from app.execution.runner import ExecutionOutcome, execute_with_state_machine
from app.policy.engine import PolicyResult, evaluate

logger = logging.getLogger(__name__)

PolicyEvaluator = Callable[[str, dict[str, Any]], PolicyResult]


def _default_github_factory() -> GitHubAdapter:
    return HttpxGitHubAdapter(token=settings.github_token)


def _default_sql_factory() -> SQLAdapter:
    return StubSQLAdapter()


def _verify_claimed_request(
    session: Session,
    row: ToolRequest,
    policy_evaluator: PolicyEvaluator,
) -> str | None:
    """Return an error reason if hashes, approval, or current policy fail verification."""
    expected_hash = compute_args_hash(row.user_id, row.tool, row.args_json)
    if not hmac.compare_digest(row.args_hash, expected_hash):
        return "Argument hash mismatch against stored request"

    if row.decision == "ask":
        approval = session.scalar(select(Approval).where(Approval.request_id == row.id))
        if approval is None:
            return "Missing human approval record"
        if approval.decision != "approved":
            return f"Approval decision is '{approval.decision}', expected 'approved'"
        if approval.approver_id != row.user_id:
            return "Approver does not match request owner"
        if not hmac.compare_digest(approval.args_hash, row.args_hash):
            return "Approved argument hash mismatch"

    current_policy = policy_evaluator(row.tool, row.args_json)
    if current_policy.policy_version != row.policy_version:
        if current_policy.decision == "deny":
            return f"Denied after policy update to version {current_policy.policy_version}"
        if row.decision == "allow" and current_policy.decision == "ask":
            return f"Requires approval under updated policy version {current_policy.policy_version}"

    return None


def _finalize_request(
    session: Session,
    row: ToolRequest,
    outcome: ExecutionOutcome,
) -> None:
    row.state = outcome.state
    if outcome.result is not None:
        row.result_json = outcome.result
    elif outcome.error is not None:
        row.result_json = {"error": outcome.error}
    session.commit()

    record(
        actor="worker",
        event=f"request_{row.state}",
        details={"tool": row.tool, "error": outcome.error},
        request_id=row.id,
    )


def claim_and_execute_request(
    request_id: UUID,
    *,
    session_factory: sessionmaker[Session] = SessionLocal,
    github_factory: Callable[[], GitHubAdapter] = _default_github_factory,
    sql_factory: Callable[[], SQLAdapter] = _default_sql_factory,
    policy_evaluator: PolicyEvaluator = evaluate,
) -> ExecutionOutcome | None:
    """Atomically claim one approved request, verify its hashes, and execute it once."""
    with session_factory() as session:
        claimed = session.execute(
            update(ToolRequest)
            .where(
                ToolRequest.id == request_id,
                ToolRequest.state == "approved",
            )
            .values(state="executing")
        )
        if claimed.rowcount != 1:
            session.rollback()
            return None
        session.commit()

        row = session.get(ToolRequest, request_id)
        if row is None:
            return None

        verification_error = _verify_claimed_request(session, row, policy_evaluator)
        if verification_error is not None:
            outcome = ExecutionOutcome(
                state=transition_state("executing", "failed"),
                error=verification_error,
            )
            _finalize_request(session, row, outcome)
            return outcome

        try:
            github = github_factory() if row.tool.startswith("github_") else None
            sql = sql_factory() if row.tool.startswith("db_") else None
        except Exception as exc:  # noqa: BLE001 - fail closed if adapter cannot initialize
            outcome = ExecutionOutcome(
                state=transition_state("executing", "failed"),
                error=str(exc) or exc.__class__.__name__,
            )
            _finalize_request(session, row, outcome)
            return outcome

        # execute_with_state_machine checks transition_state(current, "executing"),
        # so pass "approved" as the pre-claim state while DB row is already locked as "executing".
        outcome = execute_with_state_machine(
            current_state="approved",
            tool=row.tool,
            args=row.args_json,
            github=github,
            sql=sql,
            request_marker=str(row.id),
        )
        _finalize_request(session, row, outcome)
        return outcome


def run_once(
    *,
    session_factory: sessionmaker[Session] = SessionLocal,
    github_factory: Callable[[], GitHubAdapter] = _default_github_factory,
    sql_factory: Callable[[], SQLAdapter] = _default_sql_factory,
    policy_evaluator: PolicyEvaluator = evaluate,
) -> int:
    """Claim and execute all currently approved tool requests, returning count claimed."""
    with session_factory() as session:
        approved_ids = session.scalars(
            select(ToolRequest.id).where(ToolRequest.state == "approved")
        ).all()

    processed = 0
    for request_id in approved_ids:
        outcome = claim_and_execute_request(
            request_id,
            session_factory=session_factory,
            github_factory=github_factory,
            sql_factory=sql_factory,
            policy_evaluator=policy_evaluator,
        )
        if outcome is not None:
            processed += 1
    return processed


def run_forever(poll_interval: float = 2.0) -> None:
    """Continuously poll for approved requests and execute them."""
    logger.info("Worker started (poll_interval=%.1fs)", poll_interval)
    while True:
        try:
            run_once()
        except Exception:  # keep worker loop alive on transient DB errors
            logger.exception("Worker poll iteration failed")
        time.sleep(poll_interval)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    run_forever()
