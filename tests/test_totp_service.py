import uuid
from unittest.mock import MagicMock, patch

import pytest

from grpc_services.auth import AuthService
import aegis.v2.auth_pb2 as auth_pb2
from models.user import User
from utils.auth_utils import hash_password


@pytest.fixture
def auth_service():
    service = AuthService()
    service._session_factory = MagicMock()
    return service


@pytest.fixture
def mock_db(auth_service):
    db = MagicMock()
    auth_service._session_factory.return_value.__enter__.return_value = db
    auth_service._session_factory.return_value.__exit__.return_value = False
    return db


def _user():
    return User(
        id=uuid.uuid4(),
        email="a@b.com",
        password_hash=hash_password("pw"),
        is_active=True,
        workspace_id=uuid.uuid4(),
    )


def _identity(user):
    return {
        "user_id": str(user.id),
        "workspace_id": str(user.workspace_id),
        "role": "owner",
    }


@pytest.mark.asyncio
async def test_start_totp_enrollment_returns_secret_and_uri(auth_service, mock_db):
    user = _user()
    mock_db.query.return_value.filter.return_value.first.return_value = user

    with patch("grpc_services.utils.get_identity") as mock_get_id:
        mock_get_id.return_value = _identity(user)
        response = await auth_service.StartTotpEnrollment(
            auth_pb2.StartTotpEnrollmentRequest(), MagicMock()
        )

    assert len(response.secret) >= 16
    assert response.otpauth_uri.startswith("otpauth://totp/")


@pytest.mark.asyncio
async def test_start_totp_enrollment_does_not_enable_2fa(auth_service, mock_db):
    user = _user()
    mock_db.query.return_value.filter.return_value.first.return_value = user

    with patch("grpc_services.utils.get_identity") as mock_get_id:
        mock_get_id.return_value = _identity(user)
        await auth_service.StartTotpEnrollment(
            auth_pb2.StartTotpEnrollmentRequest(), MagicMock()
        )

    assert user.totp_enabled_at is None
    assert user.totp_secret_encrypted is not None
    mock_db.commit.assert_called_once()


@pytest.mark.asyncio
async def test_start_totp_enrollment_regenerates_secret_on_second_call(
    auth_service, mock_db
):
    user = _user()
    mock_db.query.return_value.filter.return_value.first.return_value = user

    with patch("grpc_services.utils.get_identity") as mock_get_id:
        mock_get_id.return_value = _identity(user)
        first = await auth_service.StartTotpEnrollment(
            auth_pb2.StartTotpEnrollmentRequest(), MagicMock()
        )
        second = await auth_service.StartTotpEnrollment(
            auth_pb2.StartTotpEnrollmentRequest(), MagicMock()
        )

    assert first.secret != second.secret
    assert user.totp_enabled_at is None
