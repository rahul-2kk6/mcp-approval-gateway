from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse

from app.approvals.service import (
    ApprovalAction,
    RequestConflictError,
    RequestNotFoundError,
    decide_request,
    get_request_preview,
    list_pending_requests,
)
from app.auth.sessions import DbSession, HumanSession, verify_csrf_token
from app.web.templating import templates

router = APIRouter(tags=["approvals"])


@router.get("/approvals", response_class=HTMLResponse)
def approvals_list_page(
    request: Request,
    session_info: HumanSession,
    db: DbSession,
):
    """List active pending tool requests owned by the signed-in human."""
    user, payload = session_info
    pending_items = list_pending_requests(user.id, db=db)
    return templates.TemplateResponse(
        request=request,
        name="approvals_list.html",
        context={
            "user": user,
            "csrf_token": payload.csrf_token,
            "requests": pending_items,
        },
    )


@router.get("/approvals/{request_id}", response_class=HTMLResponse)
def approval_preview_page(
    request: Request,
    request_id: UUID,
    session_info: HumanSession,
    db: DbSession,
):
    """Render the preview page for an owned tool request with all arguments escaped."""
    user, payload = session_info
    try:
        preview = get_request_preview(user.id, request_id, db=db)
    except RequestNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Approval request not found",
        ) from exc

    return templates.TemplateResponse(
        request=request,
        name="approvals_detail.html",
        context={
            "user": user,
            "csrf_token": payload.csrf_token,
            "preview": preview,
        },
    )


def _handle_decision(
    request_id: UUID,
    action: ApprovalAction,
    csrf_token: str | None,
    session_info: HumanSession,
    db: DbSession,
) -> RedirectResponse:
    user, payload = session_info
    verify_csrf_token(payload, csrf_token)

    try:
        decide_request(user.id, request_id, action, db=db)
    except RequestNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Approval request not found",
        ) from exc
    except RequestConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc

    return RedirectResponse(
        url=f"/approvals/{request_id}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.post("/approvals/{request_id}/approve")
def approve_request_route(
    request_id: UUID,
    session_info: HumanSession,
    db: DbSession,
    csrf_token: Annotated[str | None, Form()] = None,
):
    """Approve an owned pending request with CSRF protection."""
    return _handle_decision(request_id, "approve", csrf_token, session_info, db)


@router.post("/approvals/{request_id}/reject")
def reject_request_route(
    request_id: UUID,
    session_info: HumanSession,
    db: DbSession,
    csrf_token: Annotated[str | None, Form()] = None,
):
    """Reject an owned pending request with CSRF protection."""
    return _handle_decision(request_id, "reject", csrf_token, session_info, db)
