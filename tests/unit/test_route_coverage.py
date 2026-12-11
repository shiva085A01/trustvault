"""Route coverage and security header tests (introspects the entire FastAPI app)."""

from fastapi.routing import APIRoute, iter_route_contexts
from fastapi.testclient import TestClient

from app.auth.dependencies import require_admin, require_user, verify_csrf
from app.db import get_db
from app.main import app

PUBLIC_ALLOWLIST = {
    ("/assets/vault.css", "GET"),
    ("/assets/vault-door.webp", "GET"),
    ("/", "GET"),
    ("/healthz", "GET"),
    ("/login", "GET"),
    ("/login", "POST"),
    ("/signup", "GET"),
    ("/signup", "POST"),
}


def _collect_dependency_calls(dependant) -> list:
    calls = []
    for dep in dependant.dependencies:
        if dep.call is not None:
            calls.append(dep.call)
        calls.extend(_collect_dependency_calls(dep))
    return calls


def test_every_non_public_route_enforces_auth_or_authz():
    inspected = set()
    for route in iter_route_contexts(app.routes):
        assert isinstance(route.original_route, APIRoute), f"Review security for {route.path}"
        dep_calls = _collect_dependency_calls(route.dependant)
        has_authz = any(
            call in {require_user, require_admin} or hasattr(call, "_tv_authz_action")
            for call in dep_calls
        )
        has_doc_authz = any(hasattr(call, "_tv_authz_action") for call in dep_calls)
        has_csrf = verify_csrf in dep_calls

        for method in route.methods or set():
            if method in {"HEAD", "OPTIONS"}:
                continue
            key = (route.path, method)
            inspected.add(key)
            if key not in PUBLIC_ALLOWLIST:
                assert has_authz, f"Protected route {key} lacks require_user/require_doc_access!"
            if "{doc_id}" in route.path:
                assert has_doc_authz, f"Document route {key} bypasses central authorize()!"
            if method in {"POST", "PUT", "PATCH", "DELETE"}:
                assert has_csrf, f"State-changing route {key} lacks verify_csrf!"
    assert ("/documents/{doc_id}/download", "GET") in inspected
    assert ("/documents/{doc_id}/share", "POST") in inspected


def test_security_headers_and_unauthenticated_401():
    def _no_db():
        yield None

    app.dependency_overrides[get_db] = _no_db
    try:
        client = TestClient(app)

        login_resp = client.get("/login")
        assert login_resp.status_code == 200
        assert login_resp.headers["x-frame-options"] == "DENY"
        assert login_resp.headers["x-content-type-options"] == "nosniff"
        assert login_resp.headers["referrer-policy"] == "no-referrer"
        assert "script-src 'none'" in login_resp.headers["content-security-policy"]
        assert "no-store" in login_resp.headers["cache-control"]

        # Unauthenticated request without session cookie must fail closed with 401.
        docs_resp = client.get("/documents")
        assert docs_resp.status_code == 401
    finally:
        app.dependency_overrides.clear()


def test_homepage_has_public_account_entry_points():
    def _no_db():
        yield None

    app.dependency_overrides[get_db] = _no_db
    try:
        with TestClient(app) as client:
            response = client.get("/", follow_redirects=False)
        assert response.status_code == 200
        assert 'href="/signup"' in response.text
        assert 'href="/login"' in response.text
        assert "script-src 'none'" in response.headers["content-security-policy"]
    finally:
        app.dependency_overrides.clear()
