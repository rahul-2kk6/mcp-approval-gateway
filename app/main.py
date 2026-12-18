import contextlib

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError

from app.approvals.routes import router as approvals_router
from app.audit.logger import record
from app.audit.routes import router as audit_router
from app.auth.oauth import router as auth_router
from app.auth.tokens import (
    TokenVerifier,
    extract_bearer_token,
    reset_current_user,
    set_current_user,
    verify_token_in_db,
)
from app.config import settings
from app.mcp.server import build_mcp_asgi_app, mcp_server


def create_app(token_verifier: TokenVerifier | None = None) -> FastAPI:
    """Create and configure the FastAPI application."""
    verifier = token_verifier or verify_token_in_db

    @contextlib.asynccontextmanager
    async def lifespan(_app: FastAPI):
        async with mcp_server.session_manager.run():
            yield

    application = FastAPI(title="MCP Approval Gateway", lifespan=lifespan)

    @application.get("/healthz")
    def healthz():
        return {"status": "ok"}

    @application.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        is_https = (
            settings.base_url.lower().startswith("https://")
            or request.headers.get("x-forwarded-proto", "").lower() == "https"
        )
        if is_https:
            response.headers.setdefault(
                "Strict-Transport-Security",
                "max-age=31536000; includeSubDomains",
            )
        return response

    @application.middleware("http")
    async def require_agent_token_for_mcp(request: Request, call_next):
        if request.url.path != "/mcp" and not request.url.path.startswith("/mcp/"):
            return await call_next(request)

        raw_token = extract_bearer_token(request.headers.get("authorization"))
        if raw_token is None:
            record(actor="anonymous", event="auth_failed", details={"reason": "missing_bearer"})
            return JSONResponse(
                {"detail": "Missing or invalid bearer token"},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
            )

        try:
            user = verifier(raw_token)
        except SQLAlchemyError:
            # Fail closed when the database is unavailable.
            record(actor="anonymous", event="auth_error", details={"reason": "db_unavailable"})
            return JSONResponse({"detail": "Authentication service unavailable"}, status_code=503)

        if user is None:
            record(actor="anonymous", event="auth_failed", details={"reason": "invalid_token"})
            return JSONResponse(
                {"detail": "Invalid agent token"},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
            )

        ctx_token = set_current_user(user)
        try:
            return await call_next(request)
        finally:
            reset_current_user(ctx_token)

    application.include_router(auth_router)
    application.include_router(approvals_router)
    application.include_router(audit_router)
    application.mount("/", build_mcp_asgi_app())
    return application


app = create_app()
