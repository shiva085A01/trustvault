"""HMAC-SHA256 CSRF protection bound to the caller's session or pre-auth cookie."""

import hashlib
import hmac
import secrets

from fastapi import Request, Response

from app.config import Settings

ANON_CSRF_COOKIE_NAME = "tv_csrf_anon"


def generate_csrf_token(secret_key: str, scope: str) -> str:
    """Return `<nonce>.<hmac_sha256(scope:nonce)>` for form hidden inputs."""
    nonce = secrets.token_urlsafe(16)
    msg = f"{scope}:{nonce}".encode()
    mac = hmac.new(secret_key.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return f"{nonce}.{mac}"


def verify_csrf_token(secret_key: str, scope: str, token: str) -> bool:
    """Verify the CSRF token signature in constant time for the active scope."""
    if not token or not scope or "." not in token:
        return False
    nonce, provided_mac = token.split(".", 1)
    if not nonce or not provided_mac:
        return False
    msg = f"{scope}:{nonce}".encode()
    expected_mac = hmac.new(secret_key.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected_mac, provided_mac)


def resolve_csrf_scope(request: Request) -> str | None:
    """Bind authenticated users to their session hash, or anonymous users to `tv_csrf_anon`."""
    session_hash = getattr(request.state, "session_hash", None)
    if session_hash:
        return f"sess:{session_hash}"
    anon_cookie = request.cookies.get(ANON_CSRF_COOKIE_NAME)
    if anon_cookie:
        return f"anon:{anon_cookie}"
    return None


def ensure_anon_csrf_scope(request: Request, response: Response, settings: Settings) -> str:
    """Ensure anonymous pages (login/signup) have a pre-auth CSRF cookie scope."""
    existing = resolve_csrf_scope(request)
    if existing:
        return existing
    anon_nonce = secrets.token_urlsafe(16)
    response.set_cookie(
        key=ANON_CSRF_COOKIE_NAME,
        value=anon_nonce,
        max_age=3600,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        path="/",
    )
    return f"anon:{anon_nonce}"
