"""Unit tests for canonical hash-chain calculation and tamper verification."""

import uuid
from dataclasses import replace
from datetime import UTC, datetime, timedelta

from app.audit import (
    GENESIS_HASH,
    AuditRecordView,
    compute_entry_hash,
    verify_chain_records,
)


def _make_record(seq: int, prev_hash: str, action: str = "upload") -> AuditRecordView:
    ts = datetime(2026, 12, 5, 10, 0, 0, tzinfo=UTC) + timedelta(seconds=seq)
    actor_id = uuid.UUID("11111111-1111-1111-1111-111111111111")
    doc_id = uuid.UUID("22222222-2222-2222-2222-222222222222")
    entry_hash = compute_entry_hash(
        prev_hash=prev_hash,
        ts=ts,
        actor_id=actor_id,
        action=action,
        document_id=doc_id,
        doc_title_snapshot="Secret.pdf",
        target_user_id=None,
        outcome="allowed",
        detail={"seq": seq},
    )
    return AuditRecordView(
        seq=seq,
        ts=ts,
        actor_id=actor_id,
        action=action,
        document_id=doc_id,
        doc_title_snapshot="Secret.pdf",
        target_user_id=None,
        outcome="allowed",
        detail={"seq": seq},
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )


def test_empty_chain_verifies_to_genesis():
    result = verify_chain_records([])
    assert result.valid is True
    assert result.broken_seq is None
    assert result.head_hash == GENESIS_HASH
    assert result.total_entries == 0


def test_valid_chain_verifies_and_detects_single_byte_tamper():
    r1 = _make_record(1, GENESIS_HASH, "login")
    r2 = _make_record(2, r1.entry_hash, "upload")
    r3 = _make_record(3, r2.entry_hash, "download")

    ok = verify_chain_records([r1, r2, r3])
    assert ok.valid is True
    assert ok.broken_seq is None
    assert ok.head_hash == r3.entry_hash

    tampered = replace(r2, doc_title_snapshot="Secret.pdg")
    bad = verify_chain_records([r1, tampered, r3])
    assert bad.valid is False
    assert bad.broken_seq == 2

    gap = verify_chain_records([r1, r3])
    assert gap.valid is False
    assert gap.broken_seq == 3
