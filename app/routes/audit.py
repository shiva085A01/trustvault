"""Read-only audit log views and cryptographic hash-chain verification endpoint."""

import uuid

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from app.audit import verify_audit_chain
from app.auth.dependencies import require_user
from app.authz import AuthzAction, DocumentAccess, require_doc_access
from app.db import get_db
from app.models import AuditLog, AuditOutcome, Document, User
from app.web import render_template

router = APIRouter()


def _resolve_email_map(db: Session, rows: list[AuditLog]) -> dict[uuid.UUID, str]:
    user_ids: set[uuid.UUID] = set()
    for row in rows:
        if row.actor_id is not None:
            user_ids.add(row.actor_id)
        if row.target_user_id is not None:
            user_ids.add(row.target_user_id)
    if not user_ids:
        return {}
    pairs = db.execute(select(User.id, User.email).where(User.id.in_(user_ids))).all()
    return {uid: email for uid, email in pairs}


@router.get("/audit")
def view_audit_log(
    request: Request,
    outcome: AuditOutcome | None = None,
    current_user: User = Depends(require_user),
    db: Session = Depends(get_db, scope="function"),
) -> Response:
    """Show audit entries for the user's own documents/logins, or all entries for admin."""
    verification = verify_audit_chain(db)

    stmt = select(AuditLog)
    if not current_user.is_admin:
        owned_doc_ids = select(Document.id).where(Document.owner_id == current_user.id)
        stmt = stmt.where(
            or_(
                AuditLog.document_id.in_(owned_doc_ids),
                and_(
                    AuditLog.document_id.is_(None),
                    or_(
                        AuditLog.actor_id == current_user.id,
                        and_(
                            AuditLog.action == "login",
                            AuditLog.target_user_id == current_user.id,
                        ),
                    ),
                ),
            )
        )

    if outcome is not None:
        stmt = stmt.where(AuditLog.outcome == outcome)
    entries = list(db.scalars(stmt.order_by(AuditLog.seq.desc()).limit(250)).all())
    email_map = _resolve_email_map(db, entries)

    return render_template(
        request,
        "audit.html",
        {
            "entries": entries,
            "email_map": email_map,
            "verification": verification,
            "scoped_doc": None,
            "outcome": outcome,
        },
        current_user=current_user,
    )


@router.get("/documents/{doc_id}/audit")
def view_document_audit(
    request: Request,
    outcome: AuditOutcome | None = None,
    access: DocumentAccess = Depends(require_doc_access(AuthzAction.READ_AUDIT)),
    db: Session = Depends(get_db, scope="function"),
) -> Response:
    """Show audit entries scoped to a single document (owner or admin only)."""
    verification = verify_audit_chain(db)
    stmt = select(AuditLog).where(AuditLog.document_id == access.document.id)
    if outcome is not None:
        stmt = stmt.where(AuditLog.outcome == outcome)
    entries = list(db.scalars(stmt.order_by(AuditLog.seq.desc()).limit(250)).all())
    email_map = _resolve_email_map(db, entries)

    return render_template(
        request,
        "audit.html",
        {
            "entries": entries,
            "email_map": email_map,
            "verification": verification,
            "scoped_doc": access.document,
            "outcome": outcome,
        },
        current_user=access.user,
    )


@router.get("/audit/verify")
def verify_audit_endpoint(
    _: User = Depends(require_user),
    db: Session = Depends(get_db, scope="function"),
) -> dict:
    """Recompute the entire audit hash chain and report whether it is intact."""
    result = verify_audit_chain(db)
    return {
        "valid": result.valid,
        "broken_seq": result.broken_seq,
        "head_hash": result.head_hash,
        "total_entries": result.total_entries,
        "reason": result.reason,
    }
