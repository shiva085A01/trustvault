"""Append-only, hash-chained audit log and chain verification."""

import hashlib
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from fastapi import Request
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.db import get_session_factory
from app.models import AuditLog, AuditOutcome, Document

GENESIS_HASH = "0" * 64
# Signed 64-bit integer key for Postgres transaction-scoped advisory lock.
AUDIT_CHAIN_LOCK_KEY = 6076015350615460948

_AUDITED_ENDPOINTS = {
    "signup_submit": "signup",
    "login_submit": "login",
    "logout": "logout",
    "upload_document": "upload",
    "view_document": "view",
    "view_document_inline": "view",
    "download_document": "download",
    "share_document": "share",
    "revoke_share": "revoke",
    "delete_document": "delete",
    "view_document_audit": "read_audit",
}


def audit_denial(request: Request, status_code: int) -> None:
    """Record one rejection, including failures before the endpoint function runs."""
    route = request.scope.get("route")
    action = _AUDITED_ENDPOINTS.get(getattr(route, "name", None))
    if action is None or request.method not in route.methods:
        return
    try:
        doc_id = uuid.UUID(request.path_params.get("doc_id", ""))
    except ValueError:
        doc_id = None

    with get_session_factory().begin() as db:
        title = db.scalar(select(Document.title).where(Document.id == doc_id)) if doc_id else None
        append_audit_entry(
            db,
            actor_id=getattr(request.state, "actor_id", None),
            action=action,
            document_id=doc_id,
            doc_title_snapshot=title,
            target_user_id=getattr(request.state, "login_target", None),
            outcome=AuditOutcome.DENIED,
            detail={
                "status": status_code,
                "reason": getattr(request.state, "denial_reason", "rejected"),
            },
        )


@dataclass(frozen=True)
class AuditRecordView:
    seq: int
    ts: datetime
    actor_id: uuid.UUID | None
    action: str
    document_id: uuid.UUID | None
    doc_title_snapshot: str | None
    target_user_id: uuid.UUID | None
    outcome: str
    detail: dict[str, Any]
    prev_hash: str
    entry_hash: str


@dataclass(frozen=True)
class ChainVerificationResult:
    valid: bool
    broken_seq: int | None
    head_hash: str
    total_entries: int
    reason: str | None = None


def canonical_audit_payload(
    *,
    ts: datetime,
    actor_id: uuid.UUID | None,
    action: str,
    document_id: uuid.UUID | None,
    doc_title_snapshot: str | None,
    target_user_id: uuid.UUID | None,
    outcome: str,
    detail: dict[str, Any] | None,
) -> str:
    """Serialize audit fields deterministically so hashes match across reads and writes."""
    normalized_ts = ts.astimezone(UTC).isoformat()
    payload = {
        "ts": normalized_ts,
        "actor_id": str(actor_id) if actor_id is not None else None,
        "action": action,
        "document_id": str(document_id) if document_id is not None else None,
        "doc_title_snapshot": doc_title_snapshot,
        "target_user_id": str(target_user_id) if target_user_id is not None else None,
        "outcome": outcome,
        "detail": detail or {},
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def compute_entry_hash(
    *,
    prev_hash: str,
    ts: datetime,
    actor_id: uuid.UUID | None,
    action: str,
    document_id: uuid.UUID | None,
    doc_title_snapshot: str | None,
    target_user_id: uuid.UUID | None,
    outcome: str,
    detail: dict[str, Any] | None,
) -> str:
    """Compute SHA-256(prev_hash || canonical_json(entry fields))."""
    canonical = canonical_audit_payload(
        ts=ts,
        actor_id=actor_id,
        action=action,
        document_id=document_id,
        doc_title_snapshot=doc_title_snapshot,
        target_user_id=target_user_id,
        outcome=outcome,
        detail=detail,
    )
    digest_input = f"{prev_hash}{canonical}".encode()
    return hashlib.sha256(digest_input).hexdigest()


def append_audit_entry(
    db: Session,
    *,
    actor_id: uuid.UUID | None,
    action: str,
    outcome: AuditOutcome,
    document_id: uuid.UUID | None = None,
    doc_title_snapshot: str | None = None,
    target_user_id: uuid.UUID | None = None,
    detail: dict[str, Any] | None = None,
) -> AuditLog:
    """Append one hash-chained audit row within the caller's active transaction."""
    # Serialize writers across concurrent requests so the hash chain remains linear.
    db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": AUDIT_CHAIN_LOCK_KEY})

    prev_hash = (
        db.execute(
            select(AuditLog.entry_hash).order_by(AuditLog.seq.desc()).limit(1)
        ).scalar_one_or_none()
        or GENESIS_HASH
    )

    ts = datetime.now(UTC)
    detail_dict = detail or {}
    outcome_value = outcome.value if isinstance(outcome, AuditOutcome) else str(outcome)
    entry_hash = compute_entry_hash(
        prev_hash=prev_hash,
        ts=ts,
        actor_id=actor_id,
        action=action,
        document_id=document_id,
        doc_title_snapshot=doc_title_snapshot,
        target_user_id=target_user_id,
        outcome=outcome_value,
        detail=detail_dict,
    )

    row = AuditLog(
        ts=ts,
        actor_id=actor_id,
        action=action,
        document_id=document_id,
        doc_title_snapshot=doc_title_snapshot,
        target_user_id=target_user_id,
        outcome=outcome,
        detail=detail_dict,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )
    db.add(row)
    db.flush()
    return row


def verify_chain_records(entries: list[AuditRecordView]) -> ChainVerificationResult:
    """Verify hash continuity and row integrity across an ordered sequence of entries."""
    expected_prev = GENESIS_HASH
    head_hash = GENESIS_HASH

    for record in entries:
        if record.prev_hash != expected_prev:
            return ChainVerificationResult(
                valid=False,
                broken_seq=record.seq,
                head_hash=head_hash,
                total_entries=len(entries),
                reason="prev_hash_mismatch",
            )
        recomputed = compute_entry_hash(
            prev_hash=record.prev_hash,
            ts=record.ts,
            actor_id=record.actor_id,
            action=record.action,
            document_id=record.document_id,
            doc_title_snapshot=record.doc_title_snapshot,
            target_user_id=record.target_user_id,
            outcome=record.outcome,
            detail=record.detail,
        )
        if recomputed != record.entry_hash:
            return ChainVerificationResult(
                valid=False,
                broken_seq=record.seq,
                head_hash=head_hash,
                total_entries=len(entries),
                reason="entry_hash_mismatch",
            )
        expected_prev = record.entry_hash
        head_hash = record.entry_hash

    return ChainVerificationResult(
        valid=True,
        broken_seq=None,
        head_hash=head_hash,
        total_entries=len(entries),
        reason=None,
    )


def verify_audit_chain(db: Session) -> ChainVerificationResult:
    """Read the entire `audit_log` ordered by `seq` and verify the hash chain."""
    rows = db.execute(select(AuditLog).order_by(AuditLog.seq.asc())).scalars().all()
    records = [
        AuditRecordView(
            seq=row.seq,
            ts=row.ts,
            actor_id=row.actor_id,
            action=row.action,
            document_id=row.document_id,
            doc_title_snapshot=row.doc_title_snapshot,
            target_user_id=row.target_user_id,
            outcome=row.outcome.value
            if isinstance(row.outcome, AuditOutcome)
            else str(row.outcome),
            detail=row.detail or {},
            prev_hash=row.prev_hash,
            entry_hash=row.entry_hash,
        )
        for row in rows
    ]
    return verify_chain_records(records)
