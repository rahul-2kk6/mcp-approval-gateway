import json
from datetime import datetime
from uuid import UUID

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.audit.logger import _ensure_utc
from app.auth.sessions import DbSession, HumanSession
from app.db.models import AuditEvent, ToolRequest, User
from app.web.templating import templates

router = APIRouter(tags=["audit"])

_MAX_AUDIT_ROWS = 200


class AuditEventView(BaseModel):
    """Display model for an audit event on the user's audit log page."""

    seq: int
    request_id: UUID | None = None
    actor: str
    event: str
    details_pretty: str
    hash_prefix: str
    at: datetime


def list_user_audit_events(
    db: Session,
    user: User,
    *,
    query: str | None = None,
    limit: int = _MAX_AUDIT_ROWS,
) -> list[AuditEventView]:
    """Return newest-first audit events belonging to user, optionally filtered by query."""
    owned_request_ids = select(ToolRequest.id).where(ToolRequest.user_id == user.id)
    rows = db.scalars(
        select(AuditEvent)
        .where(
            or_(
                AuditEvent.actor.in_([user.github_id, str(user.id)]),
                AuditEvent.request_id.in_(owned_request_ids),
            )
        )
        .order_by(AuditEvent.seq.desc())
        .limit(limit)
    ).all()

    needle = (query or "").strip().lower()
    items: list[AuditEventView] = []
    for row in rows:
        details_pretty = json.dumps(
            row.details_redacted,
            indent=2,
            sort_keys=True,
            ensure_ascii=False,
        )
        if needle:
            haystack = " ".join(
                [
                    row.actor,
                    row.event,
                    str(row.request_id or ""),
                    details_pretty,
                ]
            ).lower()
            if needle not in haystack:
                continue

        items.append(
            AuditEventView(
                seq=row.seq,
                request_id=row.request_id,
                actor=row.actor,
                event=row.event,
                details_pretty=details_pretty,
                hash_prefix=row.hash[:12],
                at=_ensure_utc(row.at),
            )
        )
    return items


@router.get("/audit", response_class=HTMLResponse)
def audit_log_page(
    request: Request,
    session_info: HumanSession,
    db: DbSession,
    q: str | None = None,
):
    """Render the signed-in human user's searchable, redacted audit history."""
    user, payload = session_info
    events = list_user_audit_events(db, user, query=q)
    return templates.TemplateResponse(
        request=request,
        name="audit_log.html",
        context={
            "user": user,
            "csrf_token": payload.csrf_token,
            "events": events,
            "query": (q or "").strip(),
        },
    )
