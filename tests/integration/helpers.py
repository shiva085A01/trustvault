"""Shared HTTP test client helpers for TrustVault integration tests."""

import re
import uuid

from fastapi.testclient import TestClient

from app.main import app

_CSRF_RE = re.compile(r'name="csrf_token"\s+value="([^"]*)"')


def extract_csrf(html: str) -> str:
    match = _CSRF_RE.search(html)
    assert match is not None, "Expected csrf_token hidden input in HTML form."
    return match.group(1)


def make_client() -> TestClient:
    return TestClient(app)


def signup_user(email: str, password: str = "correct-horse-battery-123") -> TestClient:
    client = make_client()
    page = client.get("/signup")
    assert page.status_code == 200
    csrf = extract_csrf(page.text)
    resp = client.post(
        "/signup",
        data={"csrf_token": csrf, "email": email, "password": password},
        follow_redirects=False,
    )
    assert resp.status_code == 303, resp.text
    return client


def login_user(client: TestClient, email: str, password: str = "correct-horse-battery-123"):
    page = client.get("/login")
    assert page.status_code == 200
    csrf = extract_csrf(page.text)
    return client.post(
        "/login",
        data={"csrf_token": csrf, "email": email, "password": password},
        follow_redirects=False,
    )


def get_dashboard_csrf(client: TestClient) -> str:
    page = client.get("/documents")
    assert page.status_code == 200
    return extract_csrf(page.text)


def upload_document(
    client: TestClient,
    *,
    title: str = "Secret Spec",
    filename: str = "spec.txt",
    content: bytes = b"Confidential specification text",
    mime: str = "text/plain",
) -> uuid.UUID:
    csrf = get_dashboard_csrf(client)
    resp = client.post(
        "/documents/upload",
        data={"csrf_token": csrf, "title": title},
        files={"file": (filename, content, mime)},
        follow_redirects=False,
    )
    assert resp.status_code == 303, resp.text

    dash = client.get("/documents")
    assert dash.status_code == 200
    ids = re.findall(
        r"/documents/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/delete",
        dash.text,
    )
    assert ids, "Uploaded document UUID not found on My Documents page."
    return uuid.UUID(ids[0])


def share_document(
    client: TestClient,
    doc_id: uuid.UUID,
    grantee_email: str,
    level: str,
) -> uuid.UUID:
    csrf = get_dashboard_csrf(client)
    resp = client.post(
        f"/documents/{doc_id}/share",
        data={"csrf_token": csrf, "email": grantee_email, "level": level},
        follow_redirects=False,
    )
    assert resp.status_code == 303, resp.text

    dash = client.get("/documents")
    share_ids = re.findall(
        rf"/documents/{doc_id}/revoke/([0-9a-f\-]{{36}})",
        dash.text,
    )
    assert share_ids, "Share UUID not found on My Documents page after sharing."
    return uuid.UUID(share_ids[0])
