from uuid import UUID

from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import HTMLResponse

from app.approvals.service import (
    RequestNotFoundError,
    get_request_preview,
    list_pending_requests,
)
from app.auth.sessions import DbSession, HumanSession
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
