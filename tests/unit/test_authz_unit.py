"""Unit tests for the single central authorization policy in app.authz."""

import uuid
from datetime import UTC, datetime

import pytest

from app.authz import Actor, AuthzAction, DocumentSnapshot, decide_access
from app.models import ShareLevel

OWNER_ID = uuid.uuid4()
ADMIN_ID = uuid.uuid4()
STRANGER_ID = uuid.uuid4()
GRANTEE_ID = uuid.uuid4()
DOC_ID = uuid.uuid4()

OWNER = Actor(id=OWNER_ID, is_admin=False)
ADMIN = Actor(id=ADMIN_ID, is_admin=True)
STRANGER = Actor(id=STRANGER_ID, is_admin=False)
GRANTEE = Actor(id=GRANTEE_ID, is_admin=False)

ACTIVE_DOC = DocumentSnapshot(id=DOC_ID, owner_id=OWNER_ID, title="Plan.pdf", deleted_at=None)
DELETED_DOC = DocumentSnapshot(
    id=DOC_ID, owner_id=OWNER_ID, title="Plan.pdf", deleted_at=datetime.now(UTC)
)


@pytest.mark.parametrize("action", list(AuthzAction))
def test_anonymous_always_401(action: AuthzAction):
    decision = decide_access(user=None, doc=ACTIVE_DOC, active_share_level=None, action=action)
    assert decision.allowed is False
    assert decision.status_code == 401


@pytest.mark.parametrize("actor", [OWNER, ADMIN, STRANGER, GRANTEE])
@pytest.mark.parametrize("action", list(AuthzAction))
def test_missing_or_deleted_doc_denies_everyone_with_404(actor: Actor, action: AuthzAction):
    for doc in (None, DELETED_DOC):
        decision = decide_access(
            user=actor, doc=doc, active_share_level=ShareLevel.DOWNLOAD, action=action
        )
        assert decision.allowed is False
        assert decision.status_code == 404


@pytest.mark.parametrize("action", list(AuthzAction))
def test_owner_can_do_everything_on_active_doc(action: AuthzAction):
    decision = decide_access(user=OWNER, doc=ACTIVE_DOC, active_share_level=None, action=action)
    assert decision.allowed is True
    assert decision.status_code == 200


@pytest.mark.parametrize(
    ("action", "expected_allowed", "expected_status"),
    [
        (AuthzAction.VIEW, False, 404),
        (AuthzAction.DOWNLOAD, False, 404),
        (AuthzAction.SHARE, True, 200),
        (AuthzAction.REVOKE, True, 200),
        (AuthzAction.DELETE, True, 200),
        (AuthzAction.READ_AUDIT, True, 200),
    ],
)
def test_admin_least_privilege_cannot_read_file_bytes(
    action: AuthzAction, expected_allowed: bool, expected_status: int
):
    decision = decide_access(user=ADMIN, doc=ACTIVE_DOC, active_share_level=None, action=action)
    assert decision.allowed is expected_allowed
    assert decision.status_code == expected_status


@pytest.mark.parametrize("action", list(AuthzAction))
def test_stranger_or_revoked_user_gets_404_on_all_actions(action: AuthzAction):
    decision = decide_access(user=STRANGER, doc=ACTIVE_DOC, active_share_level=None, action=action)
    assert decision.allowed is False
    assert decision.status_code == 404


@pytest.mark.parametrize(
    ("action", "expected_allowed", "expected_status"),
    [
        (AuthzAction.VIEW, True, 200),
        (AuthzAction.DOWNLOAD, False, 403),
        (AuthzAction.SHARE, False, 403),
        (AuthzAction.REVOKE, False, 403),
        (AuthzAction.DELETE, False, 403),
        (AuthzAction.READ_AUDIT, False, 403),
    ],
)
def test_view_grantee_cannot_download_or_manage(
    action: AuthzAction, expected_allowed: bool, expected_status: int
):
    decision = decide_access(
        user=GRANTEE, doc=ACTIVE_DOC, active_share_level=ShareLevel.VIEW, action=action
    )
    assert decision.allowed is expected_allowed
    assert decision.status_code == expected_status


@pytest.mark.parametrize(
    ("action", "expected_allowed", "expected_status"),
    [
        (AuthzAction.VIEW, True, 200),
        (AuthzAction.DOWNLOAD, True, 200),
        (AuthzAction.SHARE, False, 403),
        (AuthzAction.REVOKE, False, 403),
        (AuthzAction.DELETE, False, 403),
        (AuthzAction.READ_AUDIT, False, 403),
    ],
)
def test_download_grantee_can_view_and_download_but_not_manage(
    action: AuthzAction, expected_allowed: bool, expected_status: int
):
    decision = decide_access(
        user=GRANTEE, doc=ACTIVE_DOC, active_share_level=ShareLevel.DOWNLOAD, action=action
    )
    assert decision.allowed is expected_allowed
    assert decision.status_code == expected_status
