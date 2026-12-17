import hmac
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

import httpx
from sqlalchemy import select, update
from sqlalchemy.orm import Session, sessionmaker

from app.approvals.service import compute_args_hash, ensure_utc
from app.approvals.state_machine import transition_state
from app.audit.logger import record
from app.config import settings
from app.db.models import Approval, ToolRequest
from app.db.session import SessionLocal
from app.execution.adapters.base import GitHubAdapter, SQLAdapter
from app.execution.adapters.github import GitHubAdapterError, HttpxGitHubAdapter
from app.execution.adapters.sql import StubSQLAdapter
from app.execution.reconcile import reconcile_unknown_request
from app.execution.runner import ExecutionOutcome, execute_with_state_machine
from app.policy.engine import PolicyResult, evaluate

logger = logging.getLogger(__name__)

PolicyEvaluator = Callable[[str, dict[str, Any]], PolicyResult]


@dataclass(frozen=True)
class WorkerCycleStats:
    """Counts of requests handled during a single worker poll cycle."""

    expired: int = 0
    executed: int = 0
    reconciled: int = 0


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
        db=session,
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


def expire_stale_pending(
    *,
    session_factory: sessionmaker[Session] = SessionLocal,
    now: datetime | None = None,
) -> int:
    """Transition pending requests past their expires_at deadline to 'expired'."""
    current_time = ensure_utc(now or datetime.now(UTC))
    expired_count = 0

    with session_factory() as session:
        pending_rows = session.scalars(
            select(ToolRequest).where(
                ToolRequest.state == "pending",
                ToolRequest.expires_at.is_not(None),
            )
        ).all()

        for row in pending_rows:
            if row.expires_at is None or ensure_utc(row.expires_at) > current_time:
                continue
            target_state = transition_state("pending", "expired")
            updated = session.execute(
                update(ToolRequest)
                .where(
                    ToolRequest.id == row.id,
                    ToolRequest.state == "pending",
                )
                .values(state=target_state)
            )
            if updated.rowcount != 1:
                continue
            session.commit()
            expired_count += 1
            record(
                actor="worker",
                event="request_expired",
                details={"tool": row.tool},
                request_id=row.id,
                db=session,
            )

    return expired_count


def recover_stale_executing(
    *,
    session_factory: sessionmaker[Session] = SessionLocal,
) -> int:
    """Move stale 'executing' requests left by a restart/crash to 'unknown'."""
    recovered_count = 0

    with session_factory() as session:
        stale_rows = session.scalars(
            select(ToolRequest).where(ToolRequest.state == "executing")
        ).all()

        for row in stale_rows:
            target_state = transition_state("executing", "unknown")
            updated = session.execute(
                update(ToolRequest)
                .where(
                    ToolRequest.id == row.id,
                    ToolRequest.state == "executing",
                )
                .values(
                    state=target_state,
                    result_json={"error": "Worker restarted while request was executing"},
                )
            )
            if updated.rowcount != 1:
                continue
            session.commit()
            recovered_count += 1
            record(
                actor="worker",
                event="request_recovered_unknown",
                details={"tool": row.tool},
                request_id=row.id,
                db=session,
            )

    return recovered_count


def reconcile_unknown_requests(
    *,
    session_factory: sessionmaker[Session] = SessionLocal,
    github_factory: Callable[[], GitHubAdapter] = _default_github_factory,
) -> int:
    """Reconcile 'unknown' requests via marker lookup without blind retries."""
    with session_factory() as session:
        unknown_ids = session.scalars(
            select(ToolRequest.id).where(ToolRequest.state == "unknown")
        ).all()

    if not unknown_ids:
        return 0

    reconciled_count = 0
    github_adapter: GitHubAdapter | None = None

    for request_id in unknown_ids:
        with session_factory() as session:
            row = session.get(ToolRequest, request_id)
            if row is None or row.state != "unknown":
                continue

            if row.tool == "github_create_issue" and github_adapter is None:
                try:
                    github_adapter = github_factory()
                except Exception as exc:  # noqa: BLE001 - keep unknown when adapter unavailable
                    logger.warning("Skipping unknown reconciliation: %s", exc)
                    continue

            try:
                outcome = reconcile_unknown_request(
                    tool=row.tool,
                    args=row.args_json,
                    request_marker=str(row.id),
                    github=github_adapter,  # type: ignore[arg-type]
                )
            except (GitHubAdapterError, TimeoutError, httpx.HTTPError) as exc:
                logger.warning("Transient error reconciling request %s: %s", row.id, exc)
                continue

            result_payload = (
                outcome.result
                if outcome.result is not None
                else {"error": outcome.error}
            )
            updated = session.execute(
                update(ToolRequest)
                .where(
                    ToolRequest.id == row.id,
                    ToolRequest.state == "unknown",
                )
                .values(
                    state=outcome.state,
                    result_json=result_payload,
                )
            )
            if updated.rowcount != 1:
                session.rollback()
                continue
            session.commit()
            reconciled_count += 1
            record(
                actor="worker",
                event=f"request_{outcome.state}",
                details={"tool": row.tool, "reconciled": True, "error": outcome.error},
                request_id=row.id,
                db=session,
            )

    return reconciled_count


def run_cycle(
    *,
    session_factory: sessionmaker[Session] = SessionLocal,
    github_factory: Callable[[], GitHubAdapter] = _default_github_factory,
    sql_factory: Callable[[], SQLAdapter] = _default_sql_factory,
    policy_evaluator: PolicyEvaluator = evaluate,
    now: datetime | None = None,
) -> WorkerCycleStats:
    """Run expiry sweep, approved execution batch, and unknown reconciliation."""
    expired = expire_stale_pending(session_factory=session_factory, now=now)

    with session_factory() as session:
        approved_ids = session.scalars(
            select(ToolRequest.id).where(ToolRequest.state == "approved")
        ).all()

    executed = 0
    for request_id in approved_ids:
        outcome = claim_and_execute_request(
            request_id,
            session_factory=session_factory,
            github_factory=github_factory,
            sql_factory=sql_factory,
            policy_evaluator=policy_evaluator,
        )
        if outcome is not None:
            executed += 1

    reconciled = reconcile_unknown_requests(
        session_factory=session_factory,
        github_factory=github_factory,
    )
    return WorkerCycleStats(expired=expired, executed=executed, reconciled=reconciled)


def run_once(
    *,
    session_factory: sessionmaker[Session] = SessionLocal,
    github_factory: Callable[[], GitHubAdapter] = _default_github_factory,
    sql_factory: Callable[[], SQLAdapter] = _default_sql_factory,
    policy_evaluator: PolicyEvaluator = evaluate,
    now: datetime | None = None,
) -> int:
    """Execute one worker cycle and return the number of approved requests claimed."""
    return run_cycle(
        session_factory=session_factory,
        github_factory=github_factory,
        sql_factory=sql_factory,
        policy_evaluator=policy_evaluator,
        now=now,
    ).executed


def run_forever(poll_interval: float = 2.0) -> None:
    """Recover interrupted executions on startup and continuously poll for work."""
    logger.info("Worker started (poll_interval=%.1fs)", poll_interval)
    recovered_on_boot = False
    while True:
        try:
            if not recovered_on_boot:
                recovered = recover_stale_executing()
                if recovered:
                    logger.warning("Recovered %d stale executing request(s) to unknown", recovered)
                recovered_on_boot = True
            run_cycle()
        except Exception:  # keep worker loop alive on transient DB errors
            logger.exception("Worker poll iteration failed")
        time.sleep(poll_interval)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    run_forever()
