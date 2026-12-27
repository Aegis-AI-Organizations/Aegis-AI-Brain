import uuid
from datetime import datetime, timezone
from models.user_session import UserSession


def test_user_session_is_revoked_false_by_default():
    session = UserSession(user_id=uuid.uuid4())
    assert session.is_revoked is False


def test_user_session_is_revoked_true_when_set():
    session = UserSession(
        user_id=uuid.uuid4(),
        revoked_at=datetime.now(timezone.utc),
        revoke_reason="user",
    )
    assert session.is_revoked is True
