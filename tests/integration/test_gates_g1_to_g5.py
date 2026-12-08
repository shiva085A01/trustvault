"""Integration tests directly proving Hard Gates G1-G5 and THREATS.md defences."""

import threading
import time
import uuid
from datetime import UTC, datetime

import pytest
from sqlalchemy import select, text, update
from sqlalchemy.exc import DBAPIError, ProgrammingError
from sqlalchemy.orm import Session

from app.audit import verify_audit_chain
from app.authz import AuthzAction, authorize
from app.cli import create_admin_user
from app.db import get_session_factory
from app.models import AuditLog, AuditOutcome, Share, User
from tests.integration.helpers import (
    get_dashboard_csrf,
    login_user,
    make_client,
    share_document,
    signup_user,
    upload_document,
)


def test_g1_idor_and_id_guessing_uniform_404():
    owner = signup_user("owner@example.com")
    stranger = signup_user("stranger@example.com")
    doc_id = upload_document(owner, title="Private Blueprint", content=b"top secret")

    unknown_id = uuid.uuid4()
    real_resp = stranger.get(f"/documents/{doc_id}/download")
    fake_resp = stranger.get(f"/documents/{unknown_id}/download")

    assert real_resp.status_code == 404
    assert fake_resp.status_code == 404
    assert real_resp.text == fake_resp.text


def test_g2_immediate_revocation_on_every_path():
    owner = signup_user("owner@example.com")
    grantee = signup_user("grantee@example.com")
    doc_id = upload_document(owner, title="Contract", filename="contract.txt", content=b"signed")
    share_id = share_document(owner, doc_id, "grantee@example.com", "download")

    assert grantee.get(f"/documents/{doc_id}").status_code == 200
    assert grantee.get(f"/documents/{doc_id}/inline").status_code == 200
    dl = grantee.get(f"/documents/{doc_id}/download")
    assert dl.status_code == 200
    assert "no-store" in dl.headers["cache-control"]

    # Owner revokes access; the very next request on every path must fail closed (404).
    revoke_resp = owner.post(
        f"/documents/{doc_id}/revoke/{share_id}",
        data={"csrf_token": get_dashboard_csrf(owner)},
        follow_redirects=False,
    )
    assert revoke_resp.status_code == 303

    assert grantee.get(f"/documents/{doc_id}").status_code == 404
    assert grantee.get(f"/documents/{doc_id}/inline").status_code == 404
    assert grantee.get(f"/documents/{doc_id}/download").status_code == 404


def test_g2_concurrent_revoke_blocks_download_via_row_lock(db_session: Session):
    owner = signup_user("owner@example.com")
    signup_user("grantee@example.com")
    doc_id = upload_document(owner, title="Race Contract", content=b"race-safe")
    share_id = share_document(owner, doc_id, "grantee@example.com", "download")
    grantee_user = db_session.execute(
        select(User).where(User.email == "grantee@example.com")
    ).scalar_one()

    factory = get_session_factory()
    # Session 1 holds row lock on the active Share row during revoke before commit.
    with factory() as s1:
        s1.execute(update(Share).where(Share.id == share_id).values(revoked_at=datetime.now(UTC)))
        decision_box: list[tuple[bool, int]] = []
        started = threading.Event()

        def _reader() -> None:
            with factory() as s2:
                started.set()
                dec = authorize(s2, grantee_user, doc_id, AuthzAction.DOWNLOAD)
                decision_box.append((dec.allowed, dec.status_code))

        t = threading.Thread(target=_reader, daemon=True)
        t.start()
        started.wait(timeout=2.0)
        time.sleep(0.1)
        s1.commit()
        t.join(timeout=5.0)

    assert decision_box == [(False, 404)]


def test_g3_view_only_cannot_download_and_safe_headers():
    owner = signup_user("owner@example.com")
    viewer = signup_user("viewer@example.com")
    doc_id = upload_document(owner, title="Read Only", filename="note.txt", content=b"view me")
    share_document(owner, doc_id, "viewer@example.com", "view")

    view_resp = viewer.get(f"/documents/{doc_id}")
    assert view_resp.status_code == 200
    assert "view me" in view_resp.text

    inline_resp = viewer.get(f"/documents/{doc_id}/inline")
    assert inline_resp.status_code == 200
    assert "sandbox" in inline_resp.headers["content-security-policy"]
    assert inline_resp.headers["x-content-type-options"] == "nosniff"

    # View-only grantee cannot download bytes -> 403.
    dl_resp = viewer.get(f"/documents/{doc_id}/download")
    assert dl_resp.status_code == 403

    # Owner download includes attachment disposition + nosniff.
    owner_dl = owner.get(f"/documents/{doc_id}/download")
    assert owner_dl.status_code == 200
    assert owner_dl.headers["content-disposition"].startswith("attachment;")
    assert owner_dl.headers["x-content-type-options"] == "nosniff"

    # Non-inline safe type (csv) shows metadata-only on /documents/{id} and 415 on /inline.
    csv_id = upload_document(
        owner, title="Data CSV", filename="data.csv", content=b"a,b\n1,2\n", mime="text/csv"
    )
    assert owner.get(f"/documents/{csv_id}").status_code == 200
    assert owner.get(f"/documents/{csv_id}/inline").status_code == 415


def test_g4_non_owner_cannot_share_revoke_delete_even_with_body_tampering():
    owner = signup_user("owner@example.com")
    grantee = signup_user("grantee@example.com")
    stranger = signup_user("stranger@example.com")

    owner_doc = upload_document(owner, title="Owner Doc")
    stranger_doc = upload_document(stranger, title="Stranger Doc")
    share_id = share_document(owner, owner_doc, "grantee@example.com", "download")

    # Grantee cannot re-share, revoke, or delete owner's document (403).
    g_csrf = get_dashboard_csrf(grantee)
    assert (
        grantee.post(
            f"/documents/{owner_doc}/share",
            data={"csrf_token": g_csrf, "email": "stranger@example.com", "level": "download"},
            follow_redirects=False,
        ).status_code
        == 403
    )
    assert (
        grantee.post(
            f"/documents/{owner_doc}/revoke/{share_id}",
            data={"csrf_token": g_csrf},
            follow_redirects=False,
        ).status_code
        == 403
    )
    assert (
        grantee.post(
            f"/documents/{owner_doc}/delete",
            data={"csrf_token": g_csrf},
            follow_redirects=False,
        ).status_code
        == 403
    )

    # Stranger sending their own doc route or owner's route with tampered document_id in body fails.
    s_csrf = get_dashboard_csrf(stranger)
    assert (
        stranger.post(
            f"/documents/{stranger_doc}/share",
            data={
                "csrf_token": s_csrf,
                "email": "grantee@example.com",
                "level": "download",
                "document_id": str(owner_doc),
            },
            follow_redirects=False,
        ).status_code
        == 400
    )
    assert (
        stranger.post(
            f"/documents/{owner_doc}/share",
            data={"csrf_token": s_csrf, "email": "stranger@example.com", "level": "download"},
            follow_redirects=False,
        ).status_code
        == 404
    )


def test_g4_neutral_error_for_self_share_and_unknown_recipient():
    owner = signup_user("owner@example.com")
    doc_id = upload_document(owner, title="Neutral Share Test")
    csrf = get_dashboard_csrf(owner)

    self_resp = owner.post(
        f"/documents/{doc_id}/share",
        data={"csrf_token": csrf, "email": "owner@example.com", "level": "view"},
        follow_redirects=False,
    )
    unknown_resp = owner.post(
        f"/documents/{doc_id}/share",
        data={
            "csrf_token": get_dashboard_csrf(owner),
            "email": "ghost@example.com",
            "level": "view",
        },
        follow_redirects=False,
    )
    assert self_resp.status_code == 400
    assert unknown_resp.status_code == 400
    assert "Unable to share document with that recipient." in self_resp.text
    assert "Unable to share document with that recipient." in unknown_resp.text


def test_g4_admin_least_privilege_governance_without_reading_bytes():
    owner = signup_user("owner@example.com")
    doc_id = upload_document(owner, title="Admin Governance Doc", content=b"private content")

    create_admin_user("admin@example.com", "admin-password-1234")
    admin = make_client()
    assert login_user(admin, "admin@example.com", "admin-password-1234").status_code == 303

    assert admin.get(f"/documents/{doc_id}").status_code == 404
    assert admin.get(f"/documents/{doc_id}/inline").status_code == 404
    assert admin.get(f"/documents/{doc_id}/download").status_code == 404
    assert admin.get(f"/documents/{doc_id}/audit").status_code == 200
    assert (
        admin.post(
            f"/documents/{doc_id}/delete",
            data={"csrf_token": get_dashboard_csrf(admin)},
            follow_redirects=False,
        ).status_code
        == 303
    )


def test_g5_exactly_one_audit_entry_per_action_and_survives_delete(db_session: Session):
    owner = signup_user("owner@example.com")
    grantee = signup_user("grantee@example.com")
    doc_id = upload_document(owner, title="Audit Tracked Doc", content=b"track me")
    share_id = share_document(owner, doc_id, "grantee@example.com", "download")
    assert grantee.get(f"/documents/{doc_id}").status_code == 200
    assert grantee.get(f"/documents/{doc_id}/download").status_code == 200
    owner.post(
        f"/documents/{doc_id}/revoke/{share_id}",
        data={"csrf_token": get_dashboard_csrf(owner)},
        follow_redirects=False,
    )
    owner.post(
        f"/documents/{doc_id}/delete",
        data={"csrf_token": get_dashboard_csrf(owner)},
        follow_redirects=False,
    )

    doc_entries = (
        db_session.execute(
            select(AuditLog).where(AuditLog.document_id == doc_id).order_by(AuditLog.seq.asc())
        )
        .scalars()
        .all()
    )
    actions = [(e.action, e.outcome) for e in doc_entries]
    assert actions == [
        ("upload", AuditOutcome.ALLOWED),
        ("share", AuditOutcome.ALLOWED),
        ("view", AuditOutcome.ALLOWED),
        ("download", AuditOutcome.ALLOWED),
        ("revoke", AuditOutcome.ALLOWED),
        ("delete", AuditOutcome.ALLOWED),
    ]
    assert all(e.doc_title_snapshot == "Audit Tracked Doc" for e in doc_entries)
    assert verify_audit_chain(db_session).valid is True


def test_g5_db_trigger_and_restricted_role_block_update_delete_truncate(db_session: Session):
    owner = signup_user("owner@example.com")
    upload_document(owner, title="Immutable Log Doc")

    # Trigger must block UPDATE, DELETE, and TRUNCATE even from migration/owner role.
    for stmt in (
        "UPDATE audit_log SET action = 'tampered' WHERE seq = 1",
        "DELETE FROM audit_log WHERE seq = 1",
        "TRUNCATE TABLE audit_log",
    ):
        with pytest.raises((ProgrammingError, DBAPIError)):
            db_session.execute(text(stmt))
        db_session.rollback()

    # Verify least-privilege app role grants (SELECT + INSERT on audit_log).
    db_session.execute(
        text(
            "DO $$ BEGIN "
            "IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tv_ro_test_role') THEN "
            "CREATE ROLE tv_ro_test_role NOLOGIN; "
            "END IF; "
            "EXECUTE format('GRANT tv_ro_test_role TO %I', current_user); "
            "END $$;"
        )
    )
    db_session.execute(text("REVOKE ALL ON TABLE audit_log FROM tv_ro_test_role"))
    db_session.execute(text("GRANT SELECT, INSERT ON TABLE audit_log TO tv_ro_test_role"))
    db_session.execute(
        text(
            "DO $$ BEGIN EXECUTE format('GRANT USAGE ON SCHEMA %I TO tv_ro_test_role', "
            "current_schema()); END $$"
        )
    )
    db_session.execute(text("SET LOCAL ROLE tv_ro_test_role"))
    assert db_session.scalar(text("SELECT count(*) FROM audit_log")) == 2
    for privilege, statement in (
        ("UPDATE", "UPDATE audit_log SET action = 'changed'"),
        ("DELETE", "DELETE FROM audit_log"),
        ("TRUNCATE", "TRUNCATE audit_log"),
    ):
        assert not db_session.scalar(
            text("SELECT has_table_privilege(current_user, 'audit_log', :privilege)"),
            {"privilege": privilege},
        )
        with pytest.raises(DBAPIError), db_session.begin_nested():
            db_session.execute(text(statement))
    db_session.rollback()


def test_g5_tampered_row_detected_by_verify_endpoint_and_ui(db_session: Session):
    owner = signup_user("owner@example.com")
    doc_id = upload_document(owner, title="Tamper Target")

    assert owner.get("/audit/verify").json()["valid"] is True

    # Simulate rogue DBA disabling trigger, altering one row, and re-enabling trigger.
    target_row = db_session.execute(
        select(AuditLog).where(AuditLog.document_id == doc_id).limit(1)
    ).scalar_one()
    db_session.execute(text("ALTER TABLE audit_log DISABLE TRIGGER audit_log_immutable_trg;"))
    try:
        db_session.execute(
            text("UPDATE audit_log SET doc_title_snapshot = 'Tamper Targes' WHERE seq = :seq"),
            {"seq": target_row.seq},
        )
    finally:
        db_session.execute(text("ALTER TABLE audit_log ENABLE TRIGGER audit_log_immutable_trg;"))
    db_session.commit()

    verify_resp = owner.get("/audit/verify")
    assert verify_resp.status_code == 200
    payload = verify_resp.json()
    assert payload["valid"] is False
    assert payload["broken_seq"] == target_row.seq

    audit_html = owner.get("/audit").text
    assert "chain broken" in audit_html


def test_g5_owner_audit_scoping_hides_other_users_docs():
    alice = signup_user("alice@example.com")
    bob = signup_user("bob@example.com")
    bob_doc = upload_document(bob, title="Bob Secret Report")

    # Alice probes Bob's doc -> denied entry belongs to Bob's doc audit, not Alice's /audit view.
    assert alice.get(f"/documents/{bob_doc}").status_code == 404

    alice_audit = alice.get("/audit").text
    assert "Bob Secret Report" not in alice_audit
    assert str(bob_doc) not in alice_audit

    bob_audit = bob.get("/audit").text
    assert "Bob Secret Report" in bob_audit
    assert "denied" in bob_audit

    # Filters must apply inside the existing owner/document scope.
    denied = bob.get(f"/documents/{bob_doc}/audit?outcome=denied").text
    assert "alice@example.com" in denied
    assert "<strong>upload</strong>" not in denied
    allowed = bob.get(f"/documents/{bob_doc}/audit?outcome=allowed").text
    assert "<strong>upload</strong>" in allowed
    assert "alice@example.com" not in allowed
    assert str(bob_doc) not in alice.get("/audit?outcome=denied").text


def test_admin_management_panel_lists_grants_without_offering_content(db_session):
    admin = signup_user("admin@example.com")
    db_session.execute(update(User).where(User.email == "admin@example.com").values(is_admin=True))
    db_session.commit()
    owner = signup_user("owner@example.com")
    reviewer = signup_user("reviewer@example.com")
    doc_id = upload_document(owner)
    share_id = share_document(owner, doc_id, "reviewer@example.com", "view")

    governance = admin.get("/documents").text
    assert f'action="/documents/{doc_id}/share"' in governance
    assert f'action="/documents/{doc_id}/revoke/{share_id}"' in governance
    assert f'href="/documents/{doc_id}"' not in governance
    assert f'href="/documents/{doc_id}/download"' not in governance
    incoming = reviewer.get("/documents").text
    assert f'href="/documents/{doc_id}"' in incoming
    assert f'action="/documents/{doc_id}/share"' not in incoming
    assert f'href="/documents/{doc_id}/download"' not in incoming


def test_upload_limits_and_xss_filename_escaping():
    alice = signup_user("alice@example.com")
    csrf = get_dashboard_csrf(alice)

    # Disallowed active content (.html) rejected with 400.
    bad = alice.post(
        "/documents/upload",
        data={"csrf_token": csrf, "title": "Evil HTML"},
        files={"file": ("xss.html", b"<script>alert(1)</script>", "text/html")},
        follow_redirects=False,
    )
    assert bad.status_code == 400

    # Oversized (> 10 MB) rejected with 400.
    big = alice.post(
        "/documents/upload",
        data={"csrf_token": get_dashboard_csrf(alice), "title": "Huge"},
        files={"file": ("huge.txt", b"a" * (10 * 1024 * 1024 + 1), "text/plain")},
        follow_redirects=False,
    )
    assert big.status_code == 400

    # XSS payload inside title and txt file body must be HTML-escaped by Jinja2.
    xss_doc_id = upload_document(
        alice,
        title="<script>alert('title')</script>",
        filename="xss.txt",
        content=b"<script>alert('body')</script>",
        mime="text/plain",
    )
    dash_html = alice.get("/documents").text
    assert "<script>alert('title')</script>" not in dash_html
    assert "&lt;script&gt;" in dash_html

    view_html = alice.get(f"/documents/{xss_doc_id}").text
    assert "<script>alert('body')</script>" not in view_html
    assert "&lt;script&gt;" in view_html
