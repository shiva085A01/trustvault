"""Central, deny-by-default authorization policy for all document actions.

This module is the ONLY place in TrustVault where document access decisions are made.
Every request re-reads current ownership, deletion state, and active share rows
directly from Postgres with zero caching or signed URLs.
"""

import enum
import uuid
from dataclasses import dataclass
from datetime import datetime

from fastapi import Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import append_audit_entry
from app.auth.dependencies import require_user
from app.db import get_db
from app.models import AuditOutcome, Document, Share, ShareLevel, User


class AuthzAction(enum.StrEnum):
    VIEW = "view"
    DOWNLOAD = "download"
    SHARE = "share"
    REVOKE = "revoke"
    DELETE = "delete"
    READ_AUDIT = "read_audit"


@dataclass(frozen=True)
class Actor:
    id: uuid.UUID
    is_admin: bool


@dataclass(frozen=True)
class DocumentSnapshot:
    id: uuid.UUID
    owner_id: uuid.UUID
    title: str
    deleted_at: datetime | None
    filename: str = ""
    mime: str = "application/octet-stream"
    size: int = 0
    sha256: str = ""
    created_at: datetime | None = None


@dataclass(frozen=True)
class Decision:
    allowed: bool
    status_code: int
    reason: str
    document: DocumentSnapshot | None = None
    share_level: ShareLevel | None = None


@dataclass(frozen=True)
class DocumentAccess:
    user: User
    document: DocumentSnapshot
    decision: Decision


_ADMIN_ALLOWED_ACTIONS = frozenset(
    {
        AuthzAction.SHARE,
        AuthzAction.REVOKE,
        AuthzAction.DELETE,
        AuthzAction.READ_AUDIT,
    }
)


def decide_access(
    *,
    user: Actor | None,
    doc: DocumentSnapshot | None,
    active_share_level: ShareLevel | None,
    action: AuthzAction,
) -> Decision:
    """Pure deny-by-default access decision function."""
    if user is None:
        return Decision(allowed=False, status_code=status.HTTP_401_UNAUTHORIZED, reason="unauth")

    if doc is None or doc.deleted_at is not None:
        return Decision(
            allowed=False,
            status_code=status.HTTP_404_NOT_FOUND,
            reason="not_found_or_deleted",
            document=doc,
        )

    # Owner has full control over active owned documents.
    if doc.owner_id == user.id:
        return Decision(
            allowed=True,
            status_code=status.HTTP_200_OK,
            reason="owner",
            document=doc,
        )

    # Admin least privilege: can manage/audit, but never read file bytes unless shared.
    if user.is_admin and action in _ADMIN_ALLOWED_ACTIONS:
        return Decision(
            allowed=True,
            status_code=status.HTTP_200_OK,
            reason="admin_governance",
            document=doc,
        )

    # Active share grants are checked strictly at the requested action level.
    if active_share_level is not None:
        if action == AuthzAction.VIEW:
            return Decision(
                allowed=True,
                status_code=status.HTTP_200_OK,
                reason="grantee_view",
                document=doc,
                share_level=active_share_level,
            )
        if action == AuthzAction.DOWNLOAD:
            if active_share_level == ShareLevel.DOWNLOAD:
                return Decision(
                    allowed=True,
                    status_code=status.HTTP_200_OK,
                    reason="grantee_download",
                    document=doc,
                    share_level=active_share_level,
                )
            return Decision(
                allowed=False,
                status_code=status.HTTP_403_FORBIDDEN,
                reason="view_only_cannot_download",
                document=doc,
                share_level=active_share_level,
            )
        return Decision(
            allowed=False,
            status_code=status.HTTP_403_FORBIDDEN,
            reason="grantee_cannot_manage",
            document=doc,
            share_level=active_share_level,
        )

    # Strangers, revoked grantees, and admins probing file bytes all get the same 404.
    return Decision(
        allowed=False,
        status_code=status.HTTP_404_NOT_FOUND,
        reason="no_access",
        document=doc,
    )


def authorize(
    db: Session,
    user: User | None,
    document_id: uuid.UUID,
    action: AuthzAction,
) -> Decision:
    """Re-read document state and active share from Postgres and decide access."""
    doc_row = db.execute(
        select(
            Document.id,
            Document.owner_id,
            Document.title,
            Document.deleted_at,
            Document.filename,
            Document.mime,
            Document.size,
            Document.sha256,
            Document.created_at,
        ).where(Document.id == document_id)
    ).first()

    doc_snapshot = (
        DocumentSnapshot(
            id=doc_row.id,
            owner_id=doc_row.owner_id,
            title=doc_row.title,
            deleted_at=doc_row.deleted_at,
            filename=doc_row.filename,
            mime=doc_row.mime,
            size=doc_row.size,
            sha256=doc_row.sha256,
            created_at=doc_row.created_at,
        )
        if doc_row is not None
        else None
    )

    active_share_level: ShareLevel | None = None
    if user is not None and doc_snapshot is not None and doc_snapshot.deleted_at is None:
        # FOR SHARE serializes concurrent read/download checks with row-level revoke updates.
        active_share_level = db.execute(
            select(Share.level)
            .where(
                Share.document_id == document_id,
                Share.grantee_id == user.id,
                Share.revoked_at.is_(None),
            )
            .with_for_update(read=True)
        ).scalar_one_or_none()

    actor = Actor(id=user.id, is_admin=user.is_admin) if user is not None else None
    return decide_access(
        user=actor,
        doc=doc_snapshot,
        active_share_level=active_share_level,
        action=action,
    )


def require_doc_access(action: AuthzAction):
    """FastAPI dependency factory enforcing `authorize()` and auditing denied attempts."""

    def _dependency(
        doc_id: uuid.UUID,
        db: Session = Depends(get_db),
        current_user: User = Depends(require_user),
    ) -> DocumentAccess:
        decision = authorize(db, current_user, doc_id, action)
        if not decision.allowed:
            append_audit_entry(
                db,
                actor_id=current_user.id,
                action=action.value,
                document_id=doc_id,
                doc_title_snapshot=decision.document.title if decision.document else None,
                outcome=AuditOutcome.DENIED,
                detail={"reason": decision.reason},
            )
            db.commit()
            detail_msg = (
                "Document not found."
                if decision.status_code == status.HTTP_404_NOT_FOUND
                else "You do not have permission for this action."
            )
            raise HTTPException(status_code=decision.status_code, detail=detail_msg)

        assert decision.document is not None
        return DocumentAccess(user=current_user, document=decision.document, decision=decision)

    # Marker attribute so route-coverage tests can confirm central authz enforcement.
    _dependency._tv_authz_action = action  # type: ignore[attr-defined]
    return _dependency
