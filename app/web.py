"""Jinja2 template rendering and shared request context helpers."""

import secrets
from datetime import UTC, datetime
from pathlib import Path

from fastapi import Request, Response
from fastapi.templating import Jinja2Templates
from jinja2 import Environment, FileSystemLoader, select_autoescape

from app.auth.csrf import generate_csrf_token, issue_anon_csrf_cookie, resolve_csrf_scope
from app.config import get_settings
from app.models import User

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
# Explicitly configure Jinja2 autoescaping (Starlette 1.x rejects autoescape kwarg).
_jinja_env = Environment(
    loader=FileSystemLoader(str(TEMPLATES_DIR)),
    autoescape=select_autoescape(["html", "xml"], default=True),
)
templates = Jinja2Templates(env=_jinja_env)


def utc_time(value: datetime) -> str:
    return value.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S")


_jinja_env.filters["utc_time"] = utc_time


def render_template(
    request: Request,
    template_name: str,
    context: dict,
    *,
    status_code: int = 200,
    current_user: User | None = None,
    ensure_anon_csrf: bool = False,
) -> Response:
    """Render a Jinja2 template once with no-store caching and a scoped CSRF token."""
    settings = get_settings()
    scope = resolve_csrf_scope(request)
    new_anon_nonce: str | None = None
    if ensure_anon_csrf and not scope:
        new_anon_nonce = secrets.token_urlsafe(16)
        scope = f"anon:{new_anon_nonce}"

    csrf_token = generate_csrf_token(settings.secret_key, scope) if scope else ""
    response = templates.TemplateResponse(
        request=request,
        name=template_name,
        context={
            **context,
            "current_user": current_user,
            "csrf_token": csrf_token,
        },
        status_code=status_code,
    )
    if new_anon_nonce is not None:
        issue_anon_csrf_cookie(response, new_anon_nonce, settings)
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
    response.headers["Pragma"] = "no-cache"
    return response


def client_ip_from_request(request: Request) -> str:
    """Use the peer address resolved by the ASGI server's trusted proxy configuration."""
    return request.client.host if request.client else "unknown"
