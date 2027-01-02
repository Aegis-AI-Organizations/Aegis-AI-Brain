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
from models.user import User, UserActivationStatus, UserRole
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

    def set(self, key, value, ex=None):
        self.data[key] = value
        return True

    def getdel(self, key):
        return self.data.pop(key, None)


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
    # The new-device alert hooks the (mock) session's commit; not under test here.
    with patch("grpc_services.auth.event.listen"):
        yield db


def _user():
    return User(
        id=uuid.uuid4(),
        email="a@b.com",
        password_hash=hash_password("pw"),
        is_active=True,
        activation_status=UserActivationStatus.active,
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
    mock_db.query.return_value.filter.return_value.with_for_update.return_value.first.return_value = user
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
    mock_db.query.return_value.filter.return_value.with_for_update.return_value.first.return_value = user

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
@pytest.mark.parametrize(
    "mutate",
    [
        lambda u: setattr(u, "is_active", False),
        lambda u: setattr(
            u, "activation_status", UserActivationStatus.pending_activation
        ),
    ],
)
async def test_verify_totp_login_refuses_inactive_user(auth_service, mock_db, mutate):
    user, secret = _user_with_totp()
    mutate(user)
    mock_db.query.return_value.filter.return_value.first.return_value = user
    _give_membership(mock_db, user)
    token = _mfa_token(user)
    context = MagicMock()

    with patch("grpc_services.auth.register_totp_failure") as mock_register:
        response = await auth_service.VerifyTotpLogin(
            auth_pb2.VerifyTotpLoginRequest(
                mfa_token=token, code=pyotp.TOTP(secret).now()
            ),
            context,
        )

    assert response.access_token == ""
    assert response.refresh_token == ""
    context.set_code.assert_called_once_with(grpc.StatusCode.UNAUTHENTICATED)
    context.set_details.assert_called_once_with("Invalid or expired MFA token")
    mock_register.assert_not_called()
    added_types = {type(c.args[0]) for c in mock_db.add.call_args_list}
    assert UserSession not in added_types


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


# ---------------------------------------------------------------------------
# Recovery codes (real in-memory DB so persistence/invalidation is exercised)
# ---------------------------------------------------------------------------


@pytest.fixture
def real_service():
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from models import Base

    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    service = AuthService()
    service._session_factory = sessionmaker(engine, expire_on_commit=False)
    yield service
    engine.dispose()


def _persist_user(service, with_totp=True):
    secret = pyotp.random_base32()
    user = User(
        id=uuid.uuid4(),
        name="U",
        email=f"{uuid.uuid4().hex[:8]}@b.com",
        password_hash=hash_password("pw"),
        is_active=True,
        role=UserRole.owner,
    )
    user.totp_secret_encrypted = encrypt_secret(secret)
    if with_totp:
        user.totp_enabled_at = datetime.now(timezone.utc)
    with service.session_factory() as db:
        db.add(user)
        db.commit()
    user.workspace_id = uuid.uuid4()
    return user, secret


def _next_step_code(secret):
    # Anti-replay forbids reusing a step; use the following 30s window.
    return pyotp.TOTP(secret).at(datetime.now(timezone.utc) + timedelta(seconds=30))


def _rows(service, user):
    from models.recovery_code import RecoveryCode

    with service.session_factory() as db:
        return db.query(RecoveryCode).filter(RecoveryCode.user_id == user.id).all()


async def _confirm(service, user, secret):
    with patch("grpc_services.utils.get_identity") as g, patch(
        "grpc_services.auth.mark_session_revoked"
    ):
        g.return_value = _identity(user)
        return await service.ConfirmTotpEnrollment(
            auth_pb2.ConfirmTotpEnrollmentRequest(code=pyotp.TOTP(secret).now()),
            MagicMock(),
        )


async def _get_me(service, user):
    with patch("grpc_services.utils.get_identity") as g:
        g.return_value = _identity(user)
        return await service.GetMe(auth_pb2.GetMeRequest(), MagicMock())


async def _regenerate(service, user, password, code, context=None):
    context = context or MagicMock()
    with patch("grpc_services.utils.get_identity") as g:
        g.return_value = _identity(user)
        resp = await service.RegenerateRecoveryCodes(
            auth_pb2.RegenerateRecoveryCodesRequest(password=password, code=code),
            context,
        )
    return resp, context


@pytest.mark.asyncio
async def test_confirm_returns_ten_codes_stored_hashed(real_service):
    from services import recovery_codes as rc

    user, secret = _persist_user(real_service, with_totp=False)
    response = await _confirm(real_service, user, secret)

    assert response.success is True
    codes = list(response.recovery_codes)
    assert len(codes) == 10
    rows = _rows(real_service, user)
    assert {r.code_hash for r in rows} == {rc.hash_code(c) for c in codes}
    assert all(r.code_hash not in codes for r in rows)


@pytest.mark.asyncio
async def test_confirm_with_wrong_code_returns_no_codes(real_service):
    user, secret = _persist_user(real_service, with_totp=False)
    with patch("grpc_services.utils.get_identity") as g:
        g.return_value = _identity(user)
        response = await real_service.ConfirmTotpEnrollment(
            auth_pb2.ConfirmTotpEnrollmentRequest(code="000000"), MagicMock()
        )
    assert response.success is False
    assert list(response.recovery_codes) == []
    assert _rows(real_service, user) == []


@pytest.mark.asyncio
async def test_get_me_reports_recovery_codes_after_enrollment(real_service):
    user, secret = _persist_user(real_service, with_totp=False)
    await _confirm(real_service, user, secret)

    me = await _get_me(real_service, user)

    assert me.totp_enabled is True
    assert me.recovery_codes_remaining == 10
    assert me.recovery_codes_generated is True


@pytest.mark.asyncio
async def test_get_me_for_2fa_off_user_has_no_recovery_info(real_service):
    user, _ = _persist_user(real_service, with_totp=False)

    me = await _get_me(real_service, user)

    assert me.totp_enabled is False
    assert me.recovery_codes_remaining == 0
    assert me.recovery_codes_generated is False


@pytest.mark.asyncio
async def test_get_me_for_legacy_2fa_user_without_codes(real_service):
    user, _ = _persist_user(real_service, with_totp=True)

    me = await _get_me(real_service, user)

    assert me.totp_enabled is True
    assert me.recovery_codes_remaining == 0
    assert me.recovery_codes_generated is False


@pytest.mark.asyncio
async def test_regenerate_success_replaces_codes_and_audits(real_service):
    from models.audit_log import AuditLog
    from services import recovery_codes as rc

    user, secret = _persist_user(real_service)
    with real_service.session_factory() as db:
        old = rc.replace_codes(db, user.id)
        db.commit()

    response, _ = await _regenerate(real_service, user, "pw", pyotp.TOTP(secret).now())

    new = list(response.recovery_codes)
    assert len(new) == 10
    assert set(new).isdisjoint(old)
    with real_service.session_factory() as db:
        # Old unused code no longer consumable, new one is.
        assert rc.consume_code(db, user.id, old[0]) is False
        assert rc.consume_code(db, user.id, new[0]) is True
        db.rollback()
        actions = [a.action for a in db.query(AuditLog).all()]
    assert "totp.recovery_regenerated" in actions
    assert len(_rows(real_service, user)) == 10


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "password,code_kind,status",
    [
        ("wrong", "good", grpc.StatusCode.UNAUTHENTICATED),
        ("pw", "bad", grpc.StatusCode.INVALID_ARGUMENT),
    ],
)
async def test_failed_regenerate_leaves_old_codes_valid(
    real_service, password, code_kind, status
):
    from services import recovery_codes as rc

    user, secret = _persist_user(real_service)
    with real_service.session_factory() as db:
        old = rc.replace_codes(db, user.id)
        db.commit()
    code = pyotp.TOTP(secret).now() if code_kind == "good" else "000000"

    response, context = await _regenerate(real_service, user, password, code)

    assert list(response.recovery_codes) == []
    context.set_code.assert_called_once_with(status)
    with real_service.session_factory() as db:
        assert rc.remaining_count(db, user.id) == 10
        assert rc.consume_code(db, user.id, old[0]) is True


@pytest.mark.asyncio
async def test_regenerate_requires_2fa_enabled(real_service):
    user, secret = _persist_user(real_service, with_totp=False)

    response, context = await _regenerate(
        real_service, user, "pw", pyotp.TOTP(secret).now()
    )

    assert list(response.recovery_codes) == []
    context.set_code.assert_called_once_with(grpc.StatusCode.FAILED_PRECONDITION)
    assert _rows(real_service, user) == []


@pytest.mark.asyncio
async def test_regenerate_rejects_replayed_totp_code(real_service):
    user, secret = _persist_user(real_service)
    code = pyotp.TOTP(secret).now()
    first, _ = await _regenerate(real_service, user, "pw", code)
    second, context = await _regenerate(real_service, user, "pw", code)

    assert len(first.recovery_codes) == 10
    assert list(second.recovery_codes) == []
    context.set_code.assert_called_once_with(grpc.StatusCode.INVALID_ARGUMENT)


@pytest.mark.asyncio
async def test_disable_removes_codes_and_reenable_leaves_none_stale(real_service):
    user, secret = _persist_user(real_service, with_totp=False)
    await _confirm(real_service, user, secret)
    assert len(_rows(real_service, user)) == 10

    with patch("grpc_services.utils.get_identity") as g, patch(
        "grpc_services.auth.mark_session_revoked"
    ):
        g.return_value = _identity(user)
        response = await real_service.DisableTotp(
            auth_pb2.DisableTotpRequest(password="pw", code=_next_step_code(secret)),
            MagicMock(),
        )
    assert response.success is True
    assert _rows(real_service, user) == []

    # Re-enable: fresh secret, no stale codes before confirm.
    with real_service.session_factory() as db:
        db_user = db.get(User, user.id)
        new_secret = pyotp.random_base32()
        db_user.totp_secret_encrypted = encrypt_secret(new_secret)
        db.commit()
    assert _rows(real_service, user) == []
    confirmed = await _confirm(real_service, user, new_secret)
    assert len(confirmed.recovery_codes) == 10
    assert len(_rows(real_service, user)) == 10


def test_regenerate_is_not_a_public_method():
    from grpc_services.interceptors import AuthInterceptor

    assert (
        "/aegis.v2.AuthService/RegenerateRecoveryCodes"
        not in AuthInterceptor._PUBLIC_METHODS
    )


# ---------------------------------------------------------------------------
# VerifyTotpLogin with a recovery code
# ---------------------------------------------------------------------------


def _seed_codes(service, user):
    from services import recovery_codes as rc

    with service.session_factory() as db:
        codes = rc.replace_codes(db, user.id)
        db.commit()
    return codes


async def _verify_login(service, user, code, jti=None, context=None):
    context = context or MagicMock()
    token = _mfa_token(user, jti=jti)
    with patch.object(
        AuthService, "_create_session_tokens", return_value=("access", "refresh", "dev")
    ):
        resp = await service.VerifyTotpLogin(
            auth_pb2.VerifyTotpLoginRequest(mfa_token=token, code=code), context
        )
    return resp, context


def _audit_actions(service):
    from models.audit_log import AuditLog

    with service.session_factory() as db:
        return [a.action for a in db.query(AuditLog).all()]


@pytest.mark.asyncio
async def test_recovery_code_login_returns_tokens_and_audits(real_service):
    user, _ = _persist_user(real_service)
    codes = _seed_codes(real_service, user)

    resp, _ctx = await _verify_login(real_service, user, codes[0])

    assert resp.access_token == "access"
    assert resp.refresh_token == "refresh"
    actions = _audit_actions(real_service)
    assert "login.success" in actions
    assert "login.recovery_code_used" in actions


@pytest.mark.asyncio
async def test_recovery_code_reuse_is_rejected_and_counted(real_service, _fake_redis):
    user, _ = _persist_user(real_service)
    codes = _seed_codes(real_service, user)
    jti = str(uuid.uuid4())

    first, _ = await _verify_login(real_service, user, codes[0], jti=jti)
    second, ctx = await _verify_login(real_service, user, codes[0], jti=jti)

    assert first.access_token == "access"
    assert second.access_token == ""
    ctx.set_code.assert_called_once_with(grpc.StatusCode.UNAUTHENTICATED)
    assert sum(int(v) for v in _fake_redis.data.values()) == 1


@pytest.mark.asyncio
async def test_recovery_code_accepts_lowercase_and_dashless(real_service):
    user, _ = _persist_user(real_service)
    codes = _seed_codes(real_service, user)

    resp, _ = await _verify_login(
        real_service, user, "  " + codes[0].lower().replace("-", " ") + " "
    )

    assert resp.access_token == "access"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "garbage", ["", "   ", "not-a-code", "é€\x00-\n", "12345", "1234567"]
)
async def test_recovery_code_garbage_is_unauthenticated(
    real_service, _fake_redis, garbage
):
    user, _ = _persist_user(real_service)
    _seed_codes(real_service, user)

    resp, ctx = await _verify_login(real_service, user, garbage)

    assert resp.access_token == ""
    ctx.set_code.assert_called_once_with(grpc.StatusCode.UNAUTHENTICATED)
    assert sum(int(v) for v in _fake_redis.data.values()) == 1


@pytest.mark.asyncio
async def test_locked_token_rejects_valid_recovery_code(real_service):
    user, _ = _persist_user(real_service)
    codes = _seed_codes(real_service, user)

    with patch("grpc_services.auth.is_totp_locked", return_value=True):
        resp, ctx = await _verify_login(real_service, user, codes[0])

    assert resp.access_token == ""
    ctx.set_code.assert_called_once_with(grpc.StatusCode.RESOURCE_EXHAUSTED)
    from services import recovery_codes as rc

    with real_service.session_factory() as db:
        assert rc.remaining_count(db, user.id) == 10


@pytest.mark.asyncio
async def test_six_digit_value_is_never_looked_up_as_recovery_code(real_service):
    user, _ = _persist_user(real_service)
    _seed_codes(real_service, user)

    with patch("grpc_services.auth.recovery_codes.consume_code") as consume:
        resp, _ = await _verify_login(real_service, user, "000000")

    consume.assert_not_called()
    assert resp.access_token == ""


@pytest.mark.asyncio
async def test_totp_login_does_not_audit_recovery_use(real_service):
    user, secret = _persist_user(real_service)
    resp, _ = await _verify_login(real_service, user, pyotp.TOTP(secret).now())

    assert resp.access_token == "access"
    assert "login.recovery_code_used" not in _audit_actions(real_service)


def test_concurrent_recovery_code_double_consume_yields_one_success(tmp_path):
    """Two threads race on the same code against a file-backed sqlite DB."""
    import threading

    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from models import Base

    engine = create_engine(
        f"sqlite:///{tmp_path / 'race.db'}",
        connect_args={"check_same_thread": False, "timeout": 30},
    )
    Base.metadata.create_all(engine)
    service = AuthService()
    service._session_factory = sessionmaker(engine, expire_on_commit=False)
    user, _ = _persist_user(service)
    code = _seed_codes(service, user)[0]

    barrier = threading.Barrier(2)
    results: list = []

    def attempt():
        token = _mfa_token(user)
        req = auth_pb2.VerifyTotpLoginRequest(mfa_token=token, code=code)
        barrier.wait()
        out, _err = service._verify_totp_login_db_sync(req)
        results.append(out is not None)

    threads = [threading.Thread(target=attempt) for _ in range(2)]
    # Patch once outside the threads: patch.object is not thread-safe.
    with patch.object(
        AuthService, "_create_session_tokens", return_value=("a", "r", "d")
    ):
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    engine.dispose()

    assert sorted(results) == [False, True]
