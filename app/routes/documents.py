"""Document listing, upload, safe view, attachment download, and deletion routes."""

import uuid
from datetime import UTC, datetime

from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    HTTPException,
    Request,
    Response,
    UploadFile,
    status,
)
from fastapi.responses import RedirectResponse
from sqlalchemy import select, update
from sqlalchemy.orm import Session, load_only

from app.audit import append_audit_entry
from app.auth.dependencies import require_authenticated_csrf, require_user
from app.authz import AuthzAction, DocumentAccess, require_doc_access
from app.config import get_settings
from app.db import get_db
from app.files import ALLOWED_EXTENSIONS, FileValidationError, is_inline_view_safe, validate_upload
from app.models import AuditOutcome, Document, Share, ShareLevel, User
from app.web import render_template

router = APIRouter()


def _load_documents_page_context(db: Session, current_user: User) -> dict:
    owned_docs = (
        db.execute(
            select(Document)
            .options(
                load_only(
                    Document.id,
                    Document.owner_id,
                    Document.title,
                    Document.filename,
                    Document.mime,
                    Document.size,
                    Document.sha256,
                    Document.created_at,
                )
            )
            .where(Document.owner_id == current_user.id, Document.deleted_at.is_(None))
            .order_by(Document.created_at.desc())
        )
        .scalars()
        .all()
    )

    shared_rows = db.execute(
        select(
            Document.id,
            Document.title,
            Document.filename,
            Document.mime,
            Document.size,
            Document.created_at,
            Share.level,
            User.email.label("owner_email"),
        )
        .join(Share, Share.document_id == Document.id)
        .join(User, User.id == Document.owner_id)
        .where(
            Share.grantee_id == current_user.id,
            Share.revoked_at.is_(None),
            Document.deleted_at.is_(None),
        )
        .order_by(Share.granted_at.desc())
    ).all()

    shared_with_me = [
        {
            "id": row.id,
            "title": row.title,
            "filename": row.filename,
            "mime": row.mime,
            "size": row.size,
            "created_at": row.created_at,
            "level": row.level.value,
            "owner_email": row.owner_email,
        }
        for row in shared_rows
    ]

    admin_docs = []
    if current_user.is_admin:
        admin_rows = db.execute(
            select(
                Document.id,
                Document.title,
                Document.filename,
                Document.mime,
                Document.size,
                Document.created_at,
                User.email.label("owner_email"),
            )
            .join(User, User.id == Document.owner_id)
            .where(Document.deleted_at.is_(None), Document.owner_id != current_user.id)
            .order_by(Document.created_at.desc())
        ).all()
        admin_docs = [
            {
                "id": row.id,
                "title": row.title,
                "filename": row.filename,
                "mime": row.mime,
                "size": row.size,
                "created_at": row.created_at,
                "owner_email": row.owner_email,
            }
            for row in admin_rows
        ]

    managed_ids = [doc.id for doc in owned_docs] + [doc["id"] for doc in admin_docs]
    shares_by_doc: dict[uuid.UUID, list[dict]] = {doc_id: [] for doc_id in managed_ids}
    if managed_ids:
        share_rows = db.execute(
            select(Share, User.email)
            .join(User, User.id == Share.grantee_id)
            .where(Share.document_id.in_(managed_ids), Share.revoked_at.is_(None))
            .order_by(Share.granted_at.desc())
        ).all()
        for share_row, grantee_email in share_rows:
            shares_by_doc[share_row.document_id].append(
                {
                    "id": share_row.id,
                    "grantee_email": grantee_email,
                    "level": share_row.level.value,
                }
            )

    return {
        "upload_extensions": tuple(ALLOWED_EXTENSIONS),
        "upload_limit": get_settings().max_upload_bytes,
        "owned_grants": sum(len(shares_by_doc[doc.id]) for doc in owned_docs),
        "owned_docs": owned_docs,
        "shares_by_doc": shares_by_doc,
        "shared_with_me": shared_with_me,
        "admin_docs": admin_docs,
    }


@router.get("/documents")
def list_documents(
    request: Request,
    current_user: User = Depends(require_user),
    db: Session = Depends(get_db, scope="function"),
) -> Response:
    """Render the My Documents workspace (owned + shared-with-me)."""
    ctx = _load_documents_page_context(db, current_user)
    ctx["error"] = None
    ctx["notice"] = None
    return render_template(request, "documents.html", ctx, current_user=current_user)


@router.post("/documents/upload", dependencies=[Depends(require_authenticated_csrf)])
async def upload_document(
    request: Request,
    title: str = Form(""),
    file: UploadFile = File(...),
    current_user: User = Depends(require_user),
    db: Session = Depends(get_db, scope="function"),
) -> Response:
    """Upload a private-by-default document (stored in Postgres bytea) with audit entry."""
    settings = get_settings()
    raw_bytes = await file.read(settings.max_upload_bytes + 1)

    try:
        validated = validate_upload(
            raw_filename=file.filename,
            declared_mime=file.content_type,
            content=raw_bytes,
            max_bytes=settings.max_upload_bytes,
        )
    except FileValidationError as exc:
        ctx = _load_documents_page_context(db, current_user)
        ctx["error"] = str(exc)
        ctx["notice"] = None
        return render_template(
            request,
            "documents.html",
            ctx,
            status_code=status.HTTP_400_BAD_REQUEST,
            current_user=current_user,
        )

    clean_title = title.strip()[:200] or validated.filename[:200]
    doc = Document(
        owner_id=current_user.id,
        title=clean_title,
        filename=validated.filename,
        mime=validated.mime,
        size=validated.size,
        sha256=validated.sha256,
        content=validated.content,
    )
    db.add(doc)
    db.flush()

    append_audit_entry(
        db,
        actor_id=current_user.id,
        action="upload",
        document_id=doc.id,
        doc_title_snapshot=doc.title,
        outcome=AuditOutcome.ALLOWED,
        detail={"filename": doc.filename, "mime": doc.mime, "size": doc.size, "sha256": doc.sha256},
    )
    db.commit()

    return RedirectResponse(url="/documents", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/documents/{doc_id}")
def view_document(
    request: Request,
    access: DocumentAccess = Depends(require_doc_access(AuthzAction.VIEW)),
    db: Session = Depends(get_db, scope="function"),
) -> Response:
    """Render metadata and sandboxed inline preview (if safe type) for authorized viewer."""
    doc = access.document
    text_preview = None
    if doc.mime == "text/plain":
        raw_content = db.scalar(select(Document.content).where(Document.id == doc.id))
        text_preview = raw_content.decode("utf-8", errors="replace")

    # The browser makes a second, independently authorized request for image and PDF bytes.
    embedded = doc.mime in {"application/pdf", "image/png", "image/jpeg"}
    append_audit_entry(
        db,
        actor_id=access.user.id,
        action="open_metadata" if embedded else "view",
        document_id=doc.id,
        doc_title_snapshot=doc.title,
        outcome=AuditOutcome.ALLOWED,
    )
    db.commit()

    can_download = (
        access.decision.reason == "owner" or access.decision.share_level == ShareLevel.DOWNLOAD
    )

    return render_template(
        request,
        "document_view.html",
        {
            "doc": doc,
            "can_download": can_download,
            "is_image": doc.mime in {"image/png", "image/jpeg"},
            "is_pdf": doc.mime == "application/pdf",
            "text_preview": text_preview,
        },
        current_user=access.user,
    )


@router.get("/documents/{doc_id}/inline")
def view_document_inline(
    access: DocumentAccess = Depends(require_doc_access(AuthzAction.VIEW)),
    db: Session = Depends(get_db, scope="function"),
) -> Response:
    """Serve safe inline bytes inside a sandboxed CSP (no caching across revokes)."""
    doc = access.document
    if not is_inline_view_safe(doc.mime):
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="Inline viewing is not supported for this file type.",
        )

    content_bytes = db.execute(select(Document.content).where(Document.id == doc.id)).scalar_one()
    append_audit_entry(
        db,
        actor_id=access.user.id,
        action="view",
        document_id=doc.id,
        doc_title_snapshot=doc.title,
        outcome=AuditOutcome.ALLOWED,
        detail={"delivery": "inline"},
    )
    db.commit()
    return Response(
        content=content_bytes,
        media_type=doc.mime,
        headers={
            "Content-Disposition": f'inline; filename="{doc.filename}"',
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "sandbox; frame-ancestors 'self'",
            "X-Frame-Options": "SAMEORIGIN",
            "Cache-Control": "no-store, no-cache, must-revalidate",
            "Pragma": "no-cache",
        },
    )


@router.get("/documents/{doc_id}/download")
def download_document(
    access: DocumentAccess = Depends(require_doc_access(AuthzAction.DOWNLOAD)),
    db: Session = Depends(get_db, scope="function"),
) -> Response:
    """Download document bytes strictly as attachment when download permission holds."""
    doc = access.document
    content_bytes = db.execute(select(Document.content).where(Document.id == doc.id)).scalar_one()

    append_audit_entry(
        db,
        actor_id=access.user.id,
        action="download",
        document_id=doc.id,
        doc_title_snapshot=doc.title,
        outcome=AuditOutcome.ALLOWED,
    )
    db.commit()

    return Response(
        content=content_bytes,
        media_type=doc.mime,
        headers={
            "Content-Disposition": f'attachment; filename="{doc.filename}"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store, no-cache, must-revalidate",
            "Pragma": "no-cache",
        },
    )


@router.post("/documents/{doc_id}/delete", dependencies=[Depends(require_authenticated_csrf)])
def delete_document(
    access: DocumentAccess = Depends(require_doc_access(AuthzAction.DELETE)),
    db: Session = Depends(get_db, scope="function"),
) -> RedirectResponse:
    """Soft-delete document and revoke all active shares while preserving audit history."""
    doc = access.document
    now = datetime.now(UTC)

    db.execute(update(Document).where(Document.id == doc.id).values(deleted_at=now))
    db.execute(
        update(Share)
        .where(Share.document_id == doc.id, Share.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    append_audit_entry(
        db,
        actor_id=access.user.id,
        action="delete",
        document_id=doc.id,
        doc_title_snapshot=doc.title,
        outcome=AuditOutcome.ALLOWED,
    )
    db.commit()

    return RedirectResponse(url="/documents", status_code=status.HTTP_303_SEE_OTHER)
