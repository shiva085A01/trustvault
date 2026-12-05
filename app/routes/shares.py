"""Document sharing and immediate revocation routes."""

import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Form, HTTPException, Request, Response, status
from fastapi.responses import RedirectResponse
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.audit import append_audit_entry
from app.auth.dependencies import require_authenticated_csrf
from app.authz import AuthzAction, DocumentAccess, require_doc_access
from app.db import get_db
from app.models import AuditOutcome, Share, ShareLevel, User
from app.routes.documents import _load_documents_page_context
from app.web import render_template

router = APIRouter()


@router.post("/documents/{doc_id}/share", dependencies=[Depends(require_authenticated_csrf)])
def share_document(
    request: Request,
    doc_id: uuid.UUID,
    email: str = Form(...),
    level: str = Form(...),
    document_id: str | None = Form(default=None),
    access: DocumentAccess = Depends(require_doc_access(AuthzAction.SHARE)),
    db: Session = Depends(get_db),
) -> Response:
    """Grant or update a user share on a document (actor always derived from session)."""
    # Reject parameter tampering if caller submitted a mismatched document_id in form body.
    if document_id is not None and document_id.strip() and document_id.strip() != str(doc_id):
        append_audit_entry(
            db,
            actor_id=access.user.id,
            action="share",
            document_id=doc_id,
            doc_title_snapshot=access.document.title,
            outcome=AuditOutcome.DENIED,
            detail={"reason": "body_doc_id_mismatch"},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Mismatched document ID."
        )

    normalized_level = level.strip().lower()
    if normalized_level not in {ShareLevel.VIEW.value, ShareLevel.DOWNLOAD.value}:
        ctx = _load_documents_page_context(db, access.user)
        ctx["error"] = "Share level must be view or download."
        ctx["notice"] = None
        return render_template(
            request,
            "documents.html",
            ctx,
            status_code=status.HTTP_400_BAD_REQUEST,
            current_user=access.user,
        )

    target_email = email.strip().lower()
    grantee = db.execute(select(User).where(User.email == target_email)).scalar_one_or_none()

    # Neutral error avoids leaking registered emails and blocks self-sharing / owner-sharing.
    if grantee is None or grantee.id == access.document.owner_id or grantee.id == access.user.id:
        append_audit_entry(
            db,
            actor_id=access.user.id,
            action="share",
            document_id=doc_id,
            doc_title_snapshot=access.document.title,
            outcome=AuditOutcome.DENIED,
            detail={"reason": "recipient_unavailable"},
        )
        db.commit()
        ctx = _load_documents_page_context(db, access.user)
        ctx["error"] = "Unable to share document with that recipient."
        ctx["notice"] = None
        return render_template(
            request,
            "documents.html",
            ctx,
            status_code=status.HTTP_400_BAD_REQUEST,
            current_user=access.user,
        )

    now = datetime.now(UTC)
    db.execute(
        update(Share)
        .where(
            Share.document_id == doc_id,
            Share.grantee_id == grantee.id,
            Share.revoked_at.is_(None),
        )
        .values(revoked_at=now)
    )
    share_level = ShareLevel(normalized_level)
    new_share = Share(
        document_id=doc_id,
        grantee_id=grantee.id,
        level=share_level,
        granted_by=access.user.id,
        granted_at=now,
    )
    db.add(new_share)
    db.flush()

    append_audit_entry(
        db,
        actor_id=access.user.id,
        action="share",
        document_id=doc_id,
        doc_title_snapshot=access.document.title,
        target_user_id=grantee.id,
        outcome=AuditOutcome.ALLOWED,
        detail={"level": share_level.value, "share_id": str(new_share.id)},
    )
    db.commit()

    return RedirectResponse(url="/documents", status_code=status.HTTP_303_SEE_OTHER)


@router.post(
    "/documents/{doc_id}/revoke/{share_id}",
    dependencies=[Depends(require_authenticated_csrf)],
)
def revoke_share(
    doc_id: uuid.UUID,
    share_id: uuid.UUID,
    access: DocumentAccess = Depends(require_doc_access(AuthzAction.REVOKE)),
    db: Session = Depends(get_db),
) -> RedirectResponse:
    """Immediately revoke an active share grant and write an audit row in the same txn."""
    share = db.execute(
        select(Share).where(
            Share.id == share_id,
            Share.document_id == doc_id,
            Share.revoked_at.is_(None),
        )
    ).scalar_one_or_none()
    if share is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Active share not found.")

    share.revoked_at = datetime.now(UTC)
    append_audit_entry(
        db,
        actor_id=access.user.id,
        action="revoke",
        document_id=doc_id,
        doc_title_snapshot=access.document.title,
        target_user_id=share.grantee_id,
        outcome=AuditOutcome.ALLOWED,
        detail={"share_id": str(share.id)},
    )
    db.commit()

    return RedirectResponse(url="/documents", status_code=status.HTTP_303_SEE_OTHER)
