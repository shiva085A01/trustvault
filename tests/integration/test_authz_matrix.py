"""Parametrized authorization matrix across actors, document states, and endpoints."""

import pytest

from app.cli import create_admin_user
from tests.integration.helpers import (
    get_dashboard_csrf,
    login_user,
    make_client,
    share_document,
    signup_user,
    upload_document,
)

# Expected HTTP status codes per (actor, endpoint) on an active document.
ACTIVE_MATRIX: dict[str, dict[str, int]] = {
    "anonymous": {
        "view": 401,
        "inline": 401,
        "download": 401,
        "audit": 401,
        "share": 401,
        "revoke": 401,
        "delete": 401,
    },
    "stranger": {
        "view": 404,
        "inline": 404,
        "download": 404,
        "audit": 404,
        "share": 404,
        "revoke": 404,
        "delete": 404,
    },
    "revoked_grantee": {
        "view": 404,
        "inline": 404,
        "download": 404,
        "audit": 404,
        "share": 404,
        "revoke": 404,
        "delete": 404,
    },
    "view_grantee": {
        "view": 200,
        "inline": 200,
        "download": 403,
        "audit": 403,
        "share": 403,
        "revoke": 403,
        "delete": 403,
    },
    "download_grantee": {
        "view": 200,
        "inline": 200,
        "download": 200,
        "audit": 403,
        "share": 403,
        "revoke": 403,
        "delete": 403,
    },
    "admin": {
        "view": 404,
        "inline": 404,
        "download": 404,
        "audit": 200,
        "share": 303,
        "revoke": 303,
        "delete": 303,
    },
    "owner": {
        "view": 200,
        "inline": 200,
        "download": 200,
        "audit": 200,
        "share": 303,
        "revoke": 303,
        "delete": 303,
    },
}


def _build_scenario(test_db_url: str):
    owner = signup_user("owner@example.com")
    stranger = signup_user("stranger@example.com")
    viewer = signup_user("viewer@example.com")
    downloader = signup_user("downloader@example.com")
    revoked = signup_user("revoked@example.com")
    recipient = signup_user("recipient@example.com")
    _ = recipient

    create_admin_user("admin@example.com", "admin-password-1234")
    admin = make_client()
    assert login_user(admin, "admin@example.com", "admin-password-1234").status_code == 303

    doc_id = upload_document(owner, title="Matrix Doc", filename="matrix.txt", content=b"hello")
    share_document(owner, doc_id, "viewer@example.com", "view")
    target_share_id = share_document(owner, doc_id, "downloader@example.com", "download")
    revoked_share_id = share_document(owner, doc_id, "revoked@example.com", "download")
    owner.post(
        f"/documents/{doc_id}/revoke/{revoked_share_id}",
        data={"csrf_token": get_dashboard_csrf(owner)},
        follow_redirects=False,
    )

    clients = {
        "anonymous": make_client(),
        "stranger": stranger,
        "revoked_grantee": revoked,
        "view_grantee": viewer,
        "download_grantee": downloader,
        "admin": admin,
        "owner": owner,
    }
    return clients, owner, doc_id, target_share_id


@pytest.mark.parametrize("actor", list(ACTIVE_MATRIX.keys()))
@pytest.mark.parametrize(
    "endpoint", ["view", "inline", "download", "audit", "share", "revoke", "delete"]
)
def test_active_document_authz_matrix(test_db_url: str, actor: str, endpoint: str):
    clients, _, doc_id, target_share_id = _build_scenario(test_db_url)
    client = clients[actor]
    expected = ACTIVE_MATRIX[actor][endpoint]

    if endpoint == "view":
        resp = client.get(f"/documents/{doc_id}", follow_redirects=False)
    elif endpoint == "inline":
        resp = client.get(f"/documents/{doc_id}/inline", follow_redirects=False)
    elif endpoint == "download":
        resp = client.get(f"/documents/{doc_id}/download", follow_redirects=False)
    elif endpoint == "audit":
        resp = client.get(f"/documents/{doc_id}/audit", follow_redirects=False)
    elif endpoint == "share":
        data = (
            {
                "csrf_token": get_dashboard_csrf(client),
                "email": "recipient@example.com",
                "level": "view",
            }
            if actor != "anonymous"
            else {}
        )
        resp = client.post(f"/documents/{doc_id}/share", data=data, follow_redirects=False)
    elif endpoint == "revoke":
        data = {"csrf_token": get_dashboard_csrf(client)} if actor != "anonymous" else {}
        resp = client.post(
            f"/documents/{doc_id}/revoke/{target_share_id}", data=data, follow_redirects=False
        )
    else:
        data = {"csrf_token": get_dashboard_csrf(client)} if actor != "anonymous" else {}
        resp = client.post(f"/documents/{doc_id}/delete", data=data, follow_redirects=False)

    assert resp.status_code == expected, (
        f"Mismatch actor={actor} endpoint={endpoint}: got {resp.status_code}, expected {expected}"
    )


@pytest.mark.parametrize(
    "actor", ["anonymous", "stranger", "view_grantee", "download_grantee", "admin", "owner"]
)
@pytest.mark.parametrize(
    "endpoint", ["view", "inline", "download", "audit", "share", "revoke", "delete"]
)
def test_deleted_document_denies_everyone(test_db_url: str, actor: str, endpoint: str):
    clients, owner, doc_id, target_share_id = _build_scenario(test_db_url)
    del_resp = owner.post(
        f"/documents/{doc_id}/delete",
        data={"csrf_token": get_dashboard_csrf(owner)},
        follow_redirects=False,
    )
    assert del_resp.status_code == 303

    client = clients[actor]
    expected = 401 if actor == "anonymous" else 404

    if endpoint == "view":
        resp = client.get(f"/documents/{doc_id}", follow_redirects=False)
    elif endpoint == "inline":
        resp = client.get(f"/documents/{doc_id}/inline", follow_redirects=False)
    elif endpoint == "download":
        resp = client.get(f"/documents/{doc_id}/download", follow_redirects=False)
    elif endpoint == "audit":
        resp = client.get(f"/documents/{doc_id}/audit", follow_redirects=False)
    elif endpoint == "share":
        data = (
            {
                "csrf_token": get_dashboard_csrf(client),
                "email": "recipient@example.com",
                "level": "view",
            }
            if actor != "anonymous"
            else {}
        )
        resp = client.post(f"/documents/{doc_id}/share", data=data, follow_redirects=False)
    elif endpoint == "revoke":
        data = {"csrf_token": get_dashboard_csrf(client)} if actor != "anonymous" else {}
        resp = client.post(
            f"/documents/{doc_id}/revoke/{target_share_id}", data=data, follow_redirects=False
        )
    else:
        data = {"csrf_token": get_dashboard_csrf(client)} if actor != "anonymous" else {}
        resp = client.post(f"/documents/{doc_id}/delete", data=data, follow_redirects=False)

    assert resp.status_code == expected
