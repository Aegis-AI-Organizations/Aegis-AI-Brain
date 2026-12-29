import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import grpc
import jwt
import pyotp
import pytest

from grpc_services.auth import AuthService
import aegis.v2.auth_pb2 as auth_pb2
from config.config import JWT_SECRET
from models.user import User, UserRole
from models.user_session import UserSession
from models.workspace_membership import WorkspaceMembership
from utils.auth_utils import hash_password
from utils.totp_crypto import encrypt_secret


class _FakeRedis:
    """In-memory stand-in so these tests never reach a real Redis."""

    def __init__(self):
        self.data = {}

    def get(self, key):
        return self.data.get(key)

    def incr(self, key):
        self.data[key] = int(self.data.get(key, 0)) + 1
        return self.data[key]

    def expire(self, key, seconds):
        return True


@pytest.fixture(autouse=True)
def _fake_redis():
    fake = _FakeRedis()
    with patch("services.totp_rate_limit._redis_client", return_value=fake):
        yield fake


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


def _identity(user, session_id=None):
    identity = {
        "user_id": str(user.id),
        "workspace_id": str(user.workspace_id),
        "role": "owner",
    }
    if session_id is not None:
        identity["session_id"] = str(session_id)
    return identity


def _make_session(user_id, **kw):
    return UserSession(id=uuid.uuid4(), user_id=user_id, **kw)


def _user_with_totp():
    user = _user()
    secret = pyotp.random_base32()
    user.totp_secret_encrypted = encrypt_secret(secret)
    user.totp_enabled_at = datetime.now(timezone.utc)
    return user, secret


def _give_membership(mock_db, user):
    mock_db.query.return_value.filter.return_value.all.return_value = [
        WorkspaceMembership(
            user_id=user.id, workspace_id=user.workspace_id, role=UserRole.owner
        )
    ]


def _mfa_token(user, jti=None, exp=None, typ="mfa_challenge"):
    return jwt.encode(
        {
            "sub": str(user.id),
            "typ": typ,
            "jti": jti or str(uuid.uuid4()),
            "exp": exp or (datetime.now(timezone.utc) + timedelta(minutes=2)),
        },
        JWT_SECRET,
        algorithm="HS256",
    )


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


# ---------------------------------------------------------------------------
# ConfirmTotpEnrollment
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_confirm_totp_enrollment_with_valid_code_enables_2fa(
    auth_service, mock_db
):
    user = _user()
    secret = pyotp.random_base32()
    user.totp_secret_encrypted = encrypt_secret(secret)
    code = pyotp.TOTP(secret).now()
    mock_db.query.return_value.filter.return_value.first.return_value = user
    mock_db.query.return_value.filter.return_value.all.return_value = []

    with patch("grpc_services.utils.get_identity") as mock_get_id:
        mock_get_id.return_value = _identity(user)
        response = await auth_service.ConfirmTotpEnrollment(
            auth_pb2.ConfirmTotpEnrollmentRequest(code=code), MagicMock()
        )

    assert response.success is True
    assert user.totp_enabled_at is not None
    mock_db.commit.assert_called_once()


@pytest.mark.asyncio
async def test_confirm_totp_enrollment_with_wrong_code_stays_disabled(
    auth_service, mock_db
):
    user = _user()
    secret = pyotp.random_base32()
    user.totp_secret_encrypted = encrypt_secret(secret)
    mock_db.query.return_value.filter.return_value.first.return_value = user

    context = MagicMock()
    with patch("grpc_services.utils.get_identity") as mock_get_id:
        mock_get_id.return_value = _identity(user)
        response = await auth_service.ConfirmTotpEnrollment(
            auth_pb2.ConfirmTotpEnrollmentRequest(code="000000"), context
        )

    assert response.success is False
    context.set_code.assert_called_once_with(grpc.StatusCode.INVALID_ARGUMENT)
    assert user.totp_enabled_at is None
    mock_db.commit.assert_not_called()


@pytest.mark.asyncio
async def test_confirm_totp_enrollment_revokes_other_sessions_not_current(
    auth_service, mock_db
):
    user = _user()
    secret = pyotp.random_base32()
    user.totp_secret_encrypted = encrypt_secret(secret)
    code = pyotp.TOTP(secret).now()
    current = _make_session(user.id)
    other = _make_session(user.id)
    mock_db.query.return_value.filter.return_value.first.return_value = user
    # The revoke query excludes the current session, so only `other` comes back.
    mock_db.query.return_value.filter.return_value.all.return_value = [other]

    with patch("grpc_services.utils.get_identity") as mock_get_id, patch(
        "grpc_services.auth.mark_session_revoked"
    ):
        mock_get_id.return_value = _identity(user, current.id)
        response = await auth_service.ConfirmTotpEnrollment(
            auth_pb2.ConfirmTotpEnrollmentRequest(code=code), MagicMock()
        )

    assert response.success is True
    assert other.revoked_at is not None
    assert other.revoke_reason == "totp_enabled"
    assert current.revoked_at is None
    mock_db.commit.assert_called_once()


# ---------------------------------------------------------------------------
# DisableTotp
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_disable_totp_requires_both_correct(auth_service, mock_db):
    user = _user()
    secret = pyotp.random_base32()
    user.totp_secret_encrypted = encrypt_secret(secret)
    user.totp_enabled_at = datetime.now(timezone.utc)
    code = pyotp.TOTP(secret).now()
    mock_db.query.return_value.filter.return_value.first.return_value = user
    mock_db.query.return_value.filter.return_value.all.return_value = []

    with patch("grpc_services.utils.get_identity") as mock_get_id:
        mock_get_id.return_value = _identity(user)
        response = await auth_service.DisableTotp(
            auth_pb2.DisableTotpRequest(password="pw", code=code), MagicMock()
        )

    assert response.success is True
    assert user.totp_secret_encrypted is None
    assert user.totp_enabled_at is None
    assert user.totp_last_used_step is None
    mock_db.commit.assert_called_once()


@pytest.mark.asyncio
async def test_disable_totp_rejects_wrong_password_even_with_right_code(
    auth_service, mock_db
):
    user = _user()
    secret = pyotp.random_base32()
    user.totp_secret_encrypted = encrypt_secret(secret)
    user.totp_enabled_at = datetime.now(timezone.utc)
    code = pyotp.TOTP(secret).now()
    mock_db.query.return_value.filter.return_value.first.return_value = user

    context = MagicMock()
    with patch("grpc_services.utils.get_identity") as mock_get_id:
        mock_get_id.return_value = _identity(user)
        response = await auth_service.DisableTotp(
            auth_pb2.DisableTotpRequest(password="wrong-pw", code=code), context
        )

    assert response.success is False
    context.set_code.assert_called_once_with(grpc.StatusCode.UNAUTHENTICATED)
    assert user.totp_enabled_at is not None
    assert user.totp_secret_encrypted is not None
    mock_db.commit.assert_not_called()


@pytest.mark.asyncio
async def test_disable_totp_rejects_wrong_code_even_with_right_password(
    auth_service, mock_db
):
    user = _user()
    secret = pyotp.random_base32()
    user.totp_secret_encrypted = encrypt_secret(secret)
    user.totp_enabled_at = datetime.now(timezone.utc)
    mock_db.query.return_value.filter.return_value.first.return_value = user

    context = MagicMock()
    with patch("grpc_services.utils.get_identity") as mock_get_id:
        mock_get_id.return_value = _identity(user)
        response = await auth_service.DisableTotp(
            auth_pb2.DisableTotpRequest(password="pw", code="000000"), context
        )

    assert response.success is False
    context.set_code.assert_called_once_with(grpc.StatusCode.INVALID_ARGUMENT)
    assert user.totp_enabled_at is not None
    assert user.totp_secret_encrypted is not None
    mock_db.commit.assert_not_called()


# ---------------------------------------------------------------------------
# VerifyTotpLogin
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_verify_totp_login_with_correct_code_returns_final_tokens(
    auth_service, mock_db
):
    user, secret = _user_with_totp()
    mock_db.query.return_value.filter.return_value.first.return_value = user
    _give_membership(mock_db, user)
    token = _mfa_token(user)

    response = await auth_service.VerifyTotpLogin(
        auth_pb2.VerifyTotpLoginRequest(mfa_token=token, code=pyotp.TOTP(secret).now()),
        MagicMock(),
    )

    assert response.access_token != ""
    assert response.refresh_token != ""
    added_types = {type(c.args[0]) for c in mock_db.add.call_args_list}
    assert UserSession in added_types


@pytest.mark.asyncio
async def test_verify_totp_login_rejects_wrong_code_and_increments_counter(
    auth_service, mock_db
):
    user, _secret = _user_with_totp()
    mock_db.query.return_value.filter.return_value.first.return_value = user
    jti = str(uuid.uuid4())
    token = _mfa_token(user, jti=jti)
    context = MagicMock()

    with patch("grpc_services.auth.register_totp_failure") as mock_register:
        response = await auth_service.VerifyTotpLogin(
            auth_pb2.VerifyTotpLoginRequest(mfa_token=token, code="000000"),
            context,
        )

    assert response.access_token == ""
    context.set_code.assert_called_once_with(grpc.StatusCode.UNAUTHENTICATED)
    mock_register.assert_called_once_with(jti)


@pytest.mark.asyncio
async def test_verify_totp_login_wrong_code_survives_register_failure_outage(
    auth_service, mock_db
):
    user, _secret = _user_with_totp()
    mock_db.query.return_value.filter.return_value.first.return_value = user
    token = _mfa_token(user)
    context = MagicMock()

    with patch(
        "grpc_services.auth.register_totp_failure", side_effect=Exception("down")
    ):
        response = await auth_service.VerifyTotpLogin(
            auth_pb2.VerifyTotpLoginRequest(mfa_token=token, code="000000"),
            context,
        )

    assert response.access_token == ""
    context.set_code.assert_called_once_with(grpc.StatusCode.UNAUTHENTICATED)


@pytest.mark.asyncio
async def test_verify_totp_login_locked_after_five_failures(auth_service, mock_db):
    user, secret = _user_with_totp()
    token = _mfa_token(user)
    context = MagicMock()

    with patch("grpc_services.auth.is_totp_locked", return_value=True), patch(
        "grpc_services.auth.verify_and_consume_totp_code"
    ) as mock_verify:
        response = await auth_service.VerifyTotpLogin(
            auth_pb2.VerifyTotpLoginRequest(
                mfa_token=token, code=pyotp.TOTP(secret).now()
            ),
            context,
        )

    assert response.access_token == ""
    context.set_code.assert_called_once_with(grpc.StatusCode.RESOURCE_EXHAUSTED)
    mock_verify.assert_not_called()
    mock_db.query.assert_not_called()


@pytest.mark.asyncio
async def test_verify_totp_login_rejects_malformed_mfa_token(auth_service, mock_db):
    context = MagicMock()

    response = await auth_service.VerifyTotpLogin(
        auth_pb2.VerifyTotpLoginRequest(mfa_token="not-a-jwt", code="123456"),
        context,
    )

    assert response.access_token == ""
    context.set_code.assert_called_once_with(grpc.StatusCode.UNAUTHENTICATED)


@pytest.mark.asyncio
async def test_verify_totp_login_rejects_expired_mfa_token(auth_service, mock_db):
    user, _secret = _user_with_totp()
    token = _mfa_token(user, exp=datetime.now(timezone.utc) - timedelta(minutes=1))
    context = MagicMock()

    response = await auth_service.VerifyTotpLogin(
        auth_pb2.VerifyTotpLoginRequest(mfa_token=token, code="123456"),
        context,
    )

    assert response.access_token == ""
    context.set_code.assert_called_once_with(grpc.StatusCode.UNAUTHENTICATED)


@pytest.mark.asyncio
async def test_verify_totp_login_rejects_wrong_typ_token(auth_service, mock_db):
    user, _secret = _user_with_totp()
    token = _mfa_token(user, typ="access")
    context = MagicMock()

    response = await auth_service.VerifyTotpLogin(
        auth_pb2.VerifyTotpLoginRequest(mfa_token=token, code="123456"),
        context,
    )

    assert response.access_token == ""
    context.set_code.assert_called_once_with(grpc.StatusCode.UNAUTHENTICATED)


@pytest.mark.asyncio
async def test_verify_totp_login_succeeds_when_redis_unreachable(auth_service, mock_db):
    user, secret = _user_with_totp()
    mock_db.query.return_value.filter.return_value.first.return_value = user
    _give_membership(mock_db, user)
    token = _mfa_token(user)

    with patch(
        "services.totp_rate_limit._redis_client",
        side_effect=Exception("down"),
    ):
        response = await auth_service.VerifyTotpLogin(
            auth_pb2.VerifyTotpLoginRequest(
                mfa_token=token, code=pyotp.TOTP(secret).now()
            ),
            MagicMock(),
        )

    assert response.access_token != ""
    assert response.refresh_token != ""
