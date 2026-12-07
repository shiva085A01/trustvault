"""Authorization matrix across all actors, document states, and endpoints.

Groups matrix assertions per document state and gives allowed mutations fresh documents.
"""

import uuid
from dataclasses import dataclass

import pytest
from fastapi.testclient import TestClient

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


@dataclass
class MatrixActors:
    clients: dict[str, TestClient]
    csrf_tokens: dict[str, str]
    owner: TestClient
    doc_id: uuid.UUID
    target_share_id: uuid.UUID


def _setup_matrix_scenario() -> MatrixActors:
    owner = signup_user("owner@example.com")
    stranger = signup_user("stranger@example.com")
    viewer = signup_user("viewer@example.com")
    downloader = signup_user("downloader@example.com")
    revoked = signup_user("revoked@example.com")
    signup_user("recipient@example.com")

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
    csrf_tokens = {
        name: get_dashboard_csrf(client) for name, client in clients.items() if name != "anonymous"
    }
    return MatrixActors(
        clients=clients,
        csrf_tokens=csrf_tokens,
        owner=owner,
        doc_id=doc_id,
        target_share_id=target_share_id,
    )


def _call_endpoint(
    scenario: MatrixActors,
    actor: str,
    endpoint: str,
    *,
    doc_id: uuid.UUID | None = None,
    share_id: uuid.UUID | None = None,
):
    client = scenario.clients[actor]
    target_doc = doc_id or scenario.doc_id
    target_share = share_id or scenario.target_share_id

    if endpoint == "view":
        return client.get(f"/documents/{target_doc}", follow_redirects=False)
    if endpoint == "inline":
        return client.get(f"/documents/{target_doc}/inline", follow_redirects=False)
    if endpoint == "download":
        return client.get(f"/documents/{target_doc}/download", follow_redirects=False)
    if endpoint == "audit":
        return client.get(f"/documents/{target_doc}/audit", follow_redirects=False)

    csrf = scenario.csrf_tokens.get(actor)
    if endpoint == "share":
        data = (
            {"csrf_token": csrf, "email": "recipient@example.com", "level": "view"} if csrf else {}
        )
        return client.post(f"/documents/{target_doc}/share", data=data, follow_redirects=False)
    if endpoint == "revoke":
        data = {"csrf_token": csrf} if csrf else {}
        return client.post(
            f"/documents/{target_doc}/revoke/{target_share}", data=data, follow_redirects=False
        )
    data = {"csrf_token": csrf} if csrf else {}
    return client.post(f"/documents/{target_doc}/delete", data=data, follow_redirects=False)


def test_active_document_authz_matrix(test_db_url: str):
    scenario = _setup_matrix_scenario()

    # 1. All 7 actors x 4 read endpoints on active doc (non-mutating).
    for actor, expected_map in ACTIVE_MATRIX.items():
        for endpoint in ("view", "inline", "download", "audit"):
            resp = _call_endpoint(scenario, actor, endpoint)
            assert resp.status_code == expected_map[endpoint], (
                f"Mismatch actor={actor} endpoint={endpoint}: "
                f"got {resp.status_code}, expected {expected_map[endpoint]}"
            )

    # 2. All 5 unauthorized actors x 3 mutation endpoints (denied without changing doc state).
    for actor in ("anonymous", "stranger", "revoked_grantee", "view_grantee", "download_grantee"):
        for endpoint in ("share", "revoke", "delete"):
            resp = _call_endpoint(scenario, actor, endpoint)
            assert resp.status_code == ACTIVE_MATRIX[actor][endpoint], (
                f"Mismatch actor={actor} endpoint={endpoint}: "
                f"got {resp.status_code}, expected {ACTIVE_MATRIX[actor][endpoint]}"
            )

    # 3. Allowed mutations for owner and admin (each uses a fresh doc so delete doesn't interfere).
    for actor in ("owner", "admin"):
        fresh_doc = upload_document(scenario.owner, title=f"Mutate-{actor}")
        fresh_share = share_document(scenario.owner, fresh_doc, "viewer@example.com", "view")

        r_share = _call_endpoint(scenario, actor, "share", doc_id=fresh_doc)
        assert r_share.status_code == ACTIVE_MATRIX[actor]["share"]

        r_revoke = _call_endpoint(scenario, actor, "revoke", doc_id=fresh_doc, share_id=fresh_share)
        assert r_revoke.status_code == ACTIVE_MATRIX[actor]["revoke"]

        r_delete = _call_endpoint(scenario, actor, "delete", doc_id=fresh_doc)
        assert r_delete.status_code == ACTIVE_MATRIX[actor]["delete"]


def test_deleted_document_denies_everyone(test_db_url: str):
    scenario = _setup_matrix_scenario()
    del_resp = scenario.owner.post(
        f"/documents/{scenario.doc_id}/delete",
        data={"csrf_token": scenario.csrf_tokens["owner"]},
        follow_redirects=False,
    )
    assert del_resp.status_code == 303

    for actor in ACTIVE_MATRIX:
        expected = 401 if actor == "anonymous" else 404
        for endpoint in ("view", "inline", "download", "audit", "share", "revoke", "delete"):
            resp = _call_endpoint(scenario, actor, endpoint)
            assert resp.status_code == expected, (
                f"Deleted doc mismatch actor={actor} endpoint={endpoint}: "
                f"got {resp.status_code}, expected {expected}"
            )


@pytest.mark.parametrize("previously_shared", [False, True], ids=["private", "fully-revoked"])
def test_no_active_grants_matrix(previously_shared):
    scenario = _setup_matrix_scenario()
    doc_id = upload_document(scenario.owner, title="Owner access only")
    if previously_shared:
        share_id = share_document(scenario.owner, doc_id, "viewer@example.com", "download")
        assert (
            _call_endpoint(
                scenario, "owner", "revoke", doc_id=doc_id, share_id=share_id
            ).status_code
            == 303
        )

    for actor in ACTIVE_MATRIX:
        for endpoint in ("view", "inline", "download", "audit", "share", "revoke", "delete"):
            if actor in {"owner", "admin"} and endpoint in {"share", "revoke", "delete"}:
                continue  # Verified on fresh, mutable documents in the active matrix.
            expected = (
                ACTIVE_MATRIX[actor][endpoint] if actor in {"owner", "admin", "anonymous"} else 404
            )
            assert (
                _call_endpoint(scenario, actor, endpoint, doc_id=doc_id).status_code == expected
            ), (actor, endpoint, previously_shared)
