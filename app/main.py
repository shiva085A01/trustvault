"""FastAPI application factory, security headers middleware, and public health check."""

from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, Response, status
from fastapi.responses import FileResponse, JSONResponse
from sqlalchemy import text
from starlette.concurrency import run_in_threadpool

from app.audit import audit_denial
from app.auth.dependencies import get_optional_user
from app.db import get_session_factory
from app.routes import audit, documents, pages, shares
from app.web import render_template

_ASSETS = Path(__file__).with_name("assets")
_DEFAULT_CSP = (
    "default-src 'self'; "
    "script-src 'none'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "frame-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)


def create_app() -> FastAPI:
    """Build and configure the TrustVault FastAPI application."""
    application = FastAPI(
        title="TrustVault-AVSR",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    @application.get("/assets/vault.css")
    def stylesheet() -> FileResponse:
        return FileResponse(_ASSETS / "vault.css", media_type="text/css")

    @application.get("/assets/vault-door.webp")
    def vault_image() -> FileResponse:
        return FileResponse(_ASSETS / "vault-door.webp", media_type="image/webp")

    @application.middleware("http")
    async def security_headers_middleware(request: Request, call_next) -> Response:
        response = await call_next(request)
        if 400 <= response.status_code < 500:
            await run_in_threadpool(audit_denial, request, response.status_code)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Content-Security-Policy", _DEFAULT_CSP)
        return response

    @application.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException) -> Response:
        accept = request.headers.get("accept", "")
        if "text/html" in accept:
            user = getattr(request.state, "user", None)
            if user is None and not getattr(request.state, "_resolved_user_sentinel", False):
                # Best-effort user lookup for nav bar without masking the original error.
                try:
                    with get_session_factory()() as db:
                        user = get_optional_user(request, db)
                except Exception:
                    user = None
            return render_template(
                request,
                "error.html",
                {"status_code": exc.status_code, "message": str(exc.detail)},
                status_code=exc.status_code,
                current_user=user,
            )
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)

    @application.get("/healthz")
    def healthz() -> JSONResponse:
        """Public health probe checking live PostgreSQL connectivity."""
        try:
            session_factory = get_session_factory()
            with session_factory() as db:
                db.execute(text("SELECT 1"))
            return JSONResponse({"status": "ok", "db": "ok"}, status_code=status.HTTP_200_OK)
        except Exception:
            return JSONResponse(
                {"status": "error", "db": "unavailable"},
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            )

    application.include_router(pages.router)
    application.include_router(documents.router)
    application.include_router(shares.router)
    application.include_router(audit.router)
    return application


app = create_app()
