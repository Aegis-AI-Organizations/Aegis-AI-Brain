import uuid
from unittest.mock import MagicMock, patch

from grpc_services.interceptors import AuthInterceptor
from models.user import UserRole


def _make_interceptor():
    interceptor = AuthInterceptor()
    interceptor._session_factory = MagicMock()
    db = MagicMock()
    interceptor._session_factory.return_value.__enter__.return_value = db
    user = MagicMock(is_active=True, role=UserRole.owner)
    db.get.side_effect = [user, MagicMock()]  # User, then WorkspaceMembership
    return interceptor


def test_resolve_identity_returns_none_when_session_revoked():
    interceptor = _make_interceptor()
    with patch("grpc_services.interceptors.is_session_revoked", return_value=True):
        identity = interceptor._resolve_identity(
            {
                "sub": str(uuid.uuid4()),
                "workspace_id": str(uuid.uuid4()),
                "session_id": "revoked-session",
            }
        )
    assert identity is None


def test_resolve_identity_includes_session_id_when_not_revoked():
    interceptor = _make_interceptor()
    with patch("grpc_services.interceptors.is_session_revoked", return_value=False):
        identity = interceptor._resolve_identity(
            {
                "sub": str(uuid.uuid4()),
                "workspace_id": str(uuid.uuid4()),
                "session_id": "revoked-session",
            }
        )
    assert identity is not None
    assert identity["session_id"] == "revoked-session"
