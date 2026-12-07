"""Audit successful content reads, rejected requests and browser preview subrequests."""

from sqlalchemy import select

from app.audit import verify_audit_chain
from app.models import AuditLog
from tests.integration.helpers import get_dashboard_csrf, make_client, signup_user, upload_document


def test_direct_inline_read_and_rejected_requests_each_have_one_record(db_session):
    owner = signup_user("owner@example.com")
    doc_id = upload_document(owner)
    path = f"/documents/{doc_id}"
    assert owner.get(f"{path}/inline").status_code == 200
    assert make_client().get(f"{path}/download").status_code == 401
    assert owner.post(f"{path}/delete", data={}).status_code == 403
    assert (
        owner.post(f"{path}/share", data={"csrf_token": get_dashboard_csrf(owner)}).status_code
        == 422
    )
    rows = db_session.scalars(
        select(AuditLog).where(AuditLog.document_id == doc_id).order_by(AuditLog.seq)
    ).all()
    assert [(row.action, row.outcome.value) for row in rows] == [
        ("upload", "allowed"),
        ("view", "allowed"),
        ("download", "denied"),
        ("delete", "denied"),
        ("share", "denied"),
    ]
    assert rows[2].actor_id is None
    assert all(row.actor_id == rows[0].actor_id for row in [rows[1], rows[3], rows[4]])
    assert verify_audit_chain(db_session).valid


def test_embedded_preview_records_one_content_view(db_session):
    owner = signup_user("owner@example.com")
    doc_id = upload_document(
        owner, filename="diagram.png", mime="image/png", content=bytes.fromhex("89504e470d0a1a0a")
    )
    path = f"/documents/{doc_id}"
    page = owner.get(path)
    assert page.status_code == 200 and f"{path}/inline" in page.text
    assert owner.get(f"{path}/inline").status_code == 200
    actions = db_session.scalars(
        select(AuditLog.action).where(AuditLog.document_id == doc_id).order_by(AuditLog.seq)
    ).all()
    assert actions == ["upload", "open_metadata", "view"]
