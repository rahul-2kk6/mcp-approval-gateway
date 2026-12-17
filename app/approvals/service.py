import hashlib
import json
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, cast
from uuid import UUID, uuid4

from pydantic import BaseModel
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.approvals.state_machine import (
    RequestState,
    can_transition,
    initial_state_for_decision,
    transition_state,
)
from app.audit.logger import record
from app.config import settings
from app.db.models import Approval, ToolRequest
from app.db.session import SessionLocal
from app.policy.engine import PolicyResult

DEFAULT_EXPIRES_MINUTES = 15

ApprovalAction = Literal["approve", "reject"]

_ACTION_TARGET_STATES: dict[ApprovalAction, RequestState] = {
    "approve": "approved",
    "reject": "rejected",
}


class RequestNotFoundError(LookupError):
    """Raised when a tool request does not exist or is not owned by the caller."""


class RequestConflictError(RuntimeError):
    """Raised when a request cannot transition due to its current state."""


class SubmitResult(BaseModel):
    """Response returned after submitting a tool call to the approval service."""

    request_id: UUID
    state: RequestState
    approval_url: str | None = None
    expires_at: datetime | None = None


class RequestStatus(BaseModel):
    """Status view returned to the requesting agent."""

    request_id: UUID
    tool: str
    state: RequestState
    decision: str
    expires_at: datetime | None = None
    result: dict[str, Any] | None = None


class PendingRequestItem(BaseModel):
    """Pending request summary shown on the human approvals list page."""

    request_id: UUID
    tool: str
    args: dict[str, Any]
    args_pretty: str
    state: RequestState
    policy_version: int
    expires_at: datetime | None = None


class RequestPreview(BaseModel):
    """Full request details shown on the human approval preview page."""

    request_id: UUID
    tool: str
    args: dict[str, Any]
    args_items: list[tuple[str, str]]
    args_pretty: str
    args_hash: str
    decision: str
    state: RequestState
    policy_version: int
    expires_at: datetime | None = None
    result: dict[str, Any] | None = None
    result_pretty: str | None = None


def ensure_utc(value: datetime) -> datetime:
    """Normalize naive or offset datetimes to timezone-aware UTC."""
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


_ensure_utc = ensure_utc


def compute_args_hash(user_id: UUID, tool: str, args: dict[str, Any]) -> str:
    """Compute a canonical SHA-256 hash over user_id, tool name, and arguments."""
    payload = {
        "user_id": str(user_id),
        "tool": tool,
        "args": args,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_approval_url(request_id: UUID) -> str:
    """Build the human approval URL for a pending request."""
    return f"{settings.base_url.rstrip('/')}/approvals/{request_id}"


@contextmanager
def _session_scope(db: Session | None):
    if db is not None:
        yield db
        return
    with SessionLocal() as session:
        yield session


def submit_request(
    user_id: UUID,
    tool: str,
    args: dict[str, Any],
    policy_result: PolicyResult,
    *,
    db: Session | None = None,
    now: datetime | None = None,
) -> SubmitResult:
    """Persist a validated, policy-evaluated tool call and return its initial state."""
    current_time = _ensure_utc(now or datetime.now(UTC))
    args_hash = compute_args_hash(user_id, tool, args)
    initial_state = initial_state_for_decision(policy_result.decision)

    with _session_scope(db) as session:
        if initial_state == "pending":
            existing_rows = session.scalars(
                select(ToolRequest).where(
                    ToolRequest.user_id == user_id,
                    ToolRequest.tool == tool,
                    ToolRequest.args_hash == args_hash,
                    ToolRequest.state == "pending",
                )
            ).all()

            expired_any = False
            for existing in existing_rows:
                existing_exp = _ensure_utc(existing.expires_at) if existing.expires_at else None
                if existing_exp is not None and existing_exp <= current_time:
                    existing.state = transition_state("pending", "expired")
                    expired_any = True
                    continue
                if expired_any:
                    session.commit()
                return SubmitResult(
                    request_id=existing.id,
                    state="pending",
                    approval_url=build_approval_url(existing.id),
                    expires_at=existing_exp,
                )

            if expired_any:
                session.commit()

        expires_at: datetime | None = None
        if initial_state == "pending":
            minutes = policy_result.expires_minutes or DEFAULT_EXPIRES_MINUTES
            expires_at = current_time + timedelta(minutes=minutes)

        request_row = ToolRequest(
            id=uuid4(),
            user_id=user_id,
            tool=tool,
            args_json=args,
            args_hash=args_hash,
            decision=policy_result.decision,
            state=initial_state,
            policy_version=policy_result.policy_version,
            expires_at=expires_at,
            result_json=None,
        )
        session.add(request_row)
        session.commit()
        session.refresh(request_row)

        approval_url = build_approval_url(request_row.id) if initial_state == "pending" else None
        record(
            actor=str(user_id),
            event=f"request_{initial_state}",
            details={"tool": tool, "decision": policy_result.decision},
            request_id=request_row.id,
            db=session,
        )
        return SubmitResult(
            request_id=request_row.id,
            state=cast(RequestState, request_row.state),
            approval_url=approval_url,
            expires_at=expires_at,
        )


def _format_json_pretty(data: dict[str, Any]) -> str:
    return json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False)


def _format_arg_value(value: Any) -> str:
    if isinstance(value, str):
        return value
    return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False)


def _load_owned_request(
    session: Session,
    user_id: UUID,
    request_id: UUID,
    current_time: datetime,
) -> ToolRequest:
    request_row = session.scalar(
        select(ToolRequest).where(
            ToolRequest.id == request_id,
            ToolRequest.user_id == user_id,
        )
    )
    if request_row is None:
        raise RequestNotFoundError(f"Tool request {request_id} not found")

    expires_at = _ensure_utc(request_row.expires_at) if request_row.expires_at else None
    if request_row.state == "pending" and expires_at is not None and expires_at <= current_time:
        request_row.state = transition_state("pending", "expired")
        session.commit()
        session.refresh(request_row)
    return request_row


def get_status(
    user_id: UUID,
    request_id: UUID,
    *,
    db: Session | None = None,
    now: datetime | None = None,
) -> RequestStatus:
    """Fetch the status of a tool request owned by user_id."""
    current_time = _ensure_utc(now or datetime.now(UTC))

    with _session_scope(db) as session:
        request_row = _load_owned_request(session, user_id, request_id, current_time)
        expires_at = _ensure_utc(request_row.expires_at) if request_row.expires_at else None

        return RequestStatus(
            request_id=request_row.id,
            tool=request_row.tool,
            state=cast(RequestState, request_row.state),
            decision=request_row.decision,
            expires_at=expires_at,
            result=request_row.result_json,
        )


def get_request_preview(
    user_id: UUID,
    request_id: UUID,
    *,
    db: Session | None = None,
    now: datetime | None = None,
) -> RequestPreview:
    """Fetch full request details and formatted arguments for the owner's preview page."""
    current_time = _ensure_utc(now or datetime.now(UTC))

    with _session_scope(db) as session:
        row = _load_owned_request(session, user_id, request_id, current_time)
        expires_at = _ensure_utc(row.expires_at) if row.expires_at else None
        args_items = [(str(k), _format_arg_value(v)) for k, v in sorted(row.args_json.items())]

        return RequestPreview(
            request_id=row.id,
            tool=row.tool,
            args=row.args_json,
            args_items=args_items,
            args_pretty=_format_json_pretty(row.args_json),
            args_hash=row.args_hash,
            decision=row.decision,
            state=cast(RequestState, row.state),
            policy_version=row.policy_version,
            expires_at=expires_at,
            result=row.result_json,
            result_pretty=_format_json_pretty(row.result_json) if row.result_json is not None else None,
        )


def list_pending_requests(
    user_id: UUID,
    *,
    db: Session | None = None,
    now: datetime | None = None,
) -> list[PendingRequestItem]:
    """Return active pending requests owned by user_id, expiring stale ones first."""
    current_time = _ensure_utc(now or datetime.now(UTC))

    with _session_scope(db) as session:
        rows = session.scalars(
            select(ToolRequest)
            .where(
                ToolRequest.user_id == user_id,
                ToolRequest.state == "pending",
            )
            .order_by(ToolRequest.expires_at.asc())
        ).all()

        items: list[PendingRequestItem] = []
        expired_any = False
        for row in rows:
            exp = _ensure_utc(row.expires_at) if row.expires_at else None
            if exp is not None and exp <= current_time:
                row.state = transition_state("pending", "expired")
                expired_any = True
                continue
            items.append(
                PendingRequestItem(
                    request_id=row.id,
                    tool=row.tool,
                    args=row.args_json,
                    args_pretty=_format_json_pretty(row.args_json),
                    state=cast(RequestState, row.state),
                    policy_version=row.policy_version,
                    expires_at=exp,
                )
            )

        if expired_any:
            session.commit()

        return items


def decide_request(
    user_id: UUID,
    request_id: UUID,
    action: ApprovalAction,
    *,
    db: Session | None = None,
    now: datetime | None = None,
) -> RequestStatus:
    """Atomically approve or reject an owned pending request and record an Approval row."""
    target_state = _ACTION_TARGET_STATES.get(action)
    if target_state is None:
        raise ValueError(f"Unsupported approval action: {action!r}")

    current_time = _ensure_utc(now or datetime.now(UTC))

    with _session_scope(db) as session:
        row = _load_owned_request(session, user_id, request_id, current_time)
        if not can_transition(cast(RequestState, row.state), target_state):
            raise RequestConflictError(
                f"Cannot {action} request {request_id} in state '{row.state}'"
            )

        updated = session.execute(
            update(ToolRequest)
            .where(
                ToolRequest.id == request_id,
                ToolRequest.user_id == user_id,
                ToolRequest.state == "pending",
            )
            .values(state=target_state)
        )
        if updated.rowcount != 1:
            session.rollback()
            raise RequestConflictError(
                f"Request {request_id} is no longer pending"
            )

        approval = Approval(
            id=uuid4(),
            request_id=row.id,
            approver_id=user_id,
            decision=target_state,
            args_hash=row.args_hash,
            decided_at=current_time,
        )
        session.add(approval)
        try:
            session.commit()
        except IntegrityError as exc:
            session.rollback()
            raise RequestConflictError(
                f"Approval already recorded for request {request_id}"
            ) from exc

        session.refresh(row)
        expires_at = _ensure_utc(row.expires_at) if row.expires_at else None

        record(
            actor=str(user_id),
            event=f"request_{target_state}",
            details={"tool": row.tool, "args_hash": row.args_hash},
            request_id=row.id,
            db=session,
        )
        return RequestStatus(
            request_id=row.id,
            tool=row.tool,
            state=cast(RequestState, row.state),
            decision=row.decision,
            expires_at=expires_at,
            result=row.result_json,
        )
