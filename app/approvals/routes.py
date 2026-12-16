from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse

from app.approvals.service import list_pending_requests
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
