import asyncio
import time
import pytest
from unittest.mock import MagicMock, patch
import grpc
from datetime import datetime, timedelta, timezone
import hashlib
import jwt
import uuid

from grpc_services.auth import AuthService
import aegis.v2.auth_pb2 as auth_pb2
import models.agent  # noqa: F401 - registers SQLAlchemy relationship targets.
from models.trusted_device import TrustedDevice
from models.workspace import Workspace
from models.onboarding_invitation import OnboardingInvitation
from models.user import User, UserActivationStatus, UserRole
from models.refresh_token import RefreshToken
from models.user_session import UserSession
from models.audit_log import AuditLog
from models.password_reset_token import PasswordResetToken
from models.workspace_membership import WorkspaceMembership
from utils.auth_utils import hash_password, verify_password
from utils.token_utils import hash_token

VALID_AGENT_TOKEN = "ag_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefg"


@pytest.fixture
def auth_service():
    service = AuthService()
    service._session_factory = MagicMock()
    return service


@pytest.fixture
def mock_db(auth_service):
    db = MagicMock()
    # Configure the session factory mock to return 'db' as a context manager
    auth_service._session_factory.return_value.__enter__.return_value = db
    # Ensure exceptions raised inside the with-block are propagated
    auth_service._session_factory.return_value.__exit__.return_value = False
    # Login counts the user's passkeys (query(count).filter(...).scalar()).
    db.query.return_value.filter.return_value.scalar.return_value = 0
    # The new-device alert hooks the (mock) session's commit; not under test here.
    with patch("grpc_services.auth.event.listen"):
        yield db


@pytest.mark.asyncio
async def test_login_success(auth_service, mock_db):
    password = "password123"
    pwd_hash = hash_password(password)
    user = User(
        id=uuid.uuid4(),
        email="test@example.com",
        password_hash=pwd_hash,
        is_active=True,
        role=UserRole.operateur,
    )
    mock_db.query.return_value.filter.return_value.first.return_value = user

    request = auth_pb2.LoginRequest(email="test@example.com", password=password)
    context = MagicMock()

    response = await auth_service.Login(request, context)

    assert response.access_token != ""
    assert response.refresh_token != ""
    added_types = {type(c.args[0]) for c in mock_db.add.call_args_list}
    assert added_types == {UserSession, RefreshToken, AuditLog, TrustedDevice}
    mock_db.commit.assert_called_once()


@pytest.mark.asyncio
async def test_login_invalid_credentials(auth_service, mock_db):
    mock_db.query.return_value.filter.return_value.first.return_value = None

    request = auth_pb2.LoginRequest(email="wrong@example.com", password="any")
    context = MagicMock()

    response = await auth_service.Login(request, context)

    context.set_code.assert_called_with(grpc.StatusCode.UNAUTHENTICATED)
    assert response.access_token == ""


@pytest.mark.asyncio
async def test_login_inactive_user(auth_service, mock_db):
    user = User(
        id=uuid.uuid4(),
        email="test@example.com",
        password_hash=hash_password("pw"),
        is_active=False,
    )
    mock_db.query.return_value.filter.return_value.first.return_value = user

    request = auth_pb2.LoginRequest(email="test@example.com", password="pw")
    context = MagicMock()

    await auth_service.Login(request, context)
    context.set_code.assert_called_with(grpc.StatusCode.PERMISSION_DENIED)


@pytest.mark.asyncio
async def test_login_db_error(auth_service, mock_db):
    password = "password123"
    pwd_hash = hash_password(password)
    user = User(
        id=uuid.uuid4(),
        email="test@example.com",
        password_hash=pwd_hash,
        is_active=True,
        role=UserRole.operateur,
    )
    mock_db.query.return_value.filter.return_value.first.return_value = user
    mock_db.commit.side_effect = Exception("DB error")

    request = auth_pb2.LoginRequest(email="test@example.com", password=password)
    context = MagicMock()

    response = await auth_service.Login(request, context)

    context.set_code.assert_called_with(grpc.StatusCode.INTERNAL)
    mock_db.rollback.assert_called_once()
    assert response.access_token == ""


CHROME_MAC_UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X) Chrome/131.0.0.0 Safari/537.36"


def _login_user():
    return User(
        id=uuid.uuid4(),
        email="a@b.com",
        password_hash=hash_password("pw"),
        is_active=True,
        workspace_id=uuid.uuid4(),
    )


def _give_membership(mock_db, user):
    mock_db.query.return_value.filter.return_value.all.return_value = [
        WorkspaceMembership(
            user_id=user.id, workspace_id=user.workspace_id, role=UserRole.owner
        )
    ]


def _added(mock_db, cls):
    return [c.args[0] for c in mock_db.add.call_args_list if isinstance(c.args[0], cls)]


@pytest.mark.asyncio
async def test_login_creates_user_session_from_metadata(auth_service, mock_db):
    user = _login_user()
    mock_db.query.return_value.filter.return_value.first.return_value = user
    _give_membership(mock_db, user)
    context = MagicMock()
    context.invocation_metadata.return_value = (
        ("client-ip", "203.0.113.5"),
        ("client-user-agent", CHROME_MAC_UA),
    )
    request = auth_pb2.LoginRequest(email="a@b.com", password="pw")
    await auth_service.Login(request, context)
    added_session = _added(mock_db, UserSession)[0]
    assert added_session.ip_address == "203.0.113.5"
    assert added_session.device_name == "Mac"
    assert added_session.browser == "Chrome"


@pytest.mark.asyncio
async def test_login_without_metadata_leaves_device_fields_none(auth_service, mock_db):
    user = _login_user()
    mock_db.query.return_value.filter.return_value.first.return_value = user
    _give_membership(mock_db, user)
    context = MagicMock()
    context.invocation_metadata.return_value = ()
    request = auth_pb2.LoginRequest(email="a@b.com", password="pw")
    await auth_service.Login(request, context)
    added_session = _added(mock_db, UserSession)[0]
    assert added_session.ip_address is None
    assert added_session.device_name is None


@pytest.mark.asyncio
async def test_login_success_writes_audit_log(auth_service, mock_db):
    user = _login_user()
    mock_db.query.return_value.filter.return_value.first.return_value = user
    _give_membership(mock_db, user)
    context = MagicMock()
    context.invocation_metadata.return_value = (
        ("client-ip", "203.0.113.5"),
        ("client-user-agent", CHROME_MAC_UA),
    )
    request = auth_pb2.LoginRequest(email="a@b.com", password="pw")
    await auth_service.Login(request, context)
    logs = _added(mock_db, AuditLog)
    assert [log.action for log in logs] == ["login.success"]
    assert logs[0].user_id == user.id
    assert logs[0].target_id == str(user.id)
    assert logs[0].ip_address == "203.0.113.5"


@pytest.mark.asyncio
async def test_login_invalid_credentials_writes_audit_log(auth_service, mock_db):
    mock_db.query.return_value.filter.return_value.first.return_value = None
    context = MagicMock()
    context.invocation_metadata.return_value = (("client-ip", "203.0.113.5"),)
    request = auth_pb2.LoginRequest(email="wrong@example.com", password="any")
    await auth_service.Login(request, context)
    logs = _added(mock_db, AuditLog)
    assert [log.action for log in logs] == ["login.failed"]
    assert logs[0].user_id is None
    assert logs[0].target_id == "wrong@example.com"
    assert logs[0].ip_address == "203.0.113.5"
    mock_db.commit.assert_called_once()


def _login_user_with_totp():
    user = _login_user()
    user.totp_enabled_at = datetime.now(timezone.utc)
    return user


@pytest.mark.asyncio
async def test_login_with_totp_enabled_returns_challenge_not_tokens(
    auth_service, mock_db
):
    user = _login_user_with_totp()
    mock_db.query.return_value.filter.return_value.first.return_value = user
    context = MagicMock()
    request = auth_pb2.LoginRequest(email="a@b.com", password="pw")

    response = await auth_service.Login(request, context)

    assert response.requires_totp is True
    assert response.access_token == ""
    assert response.refresh_token == ""
    assert response.mfa_token != ""


@pytest.mark.asyncio
async def test_login_with_totp_enabled_does_not_create_a_session(auth_service, mock_db):
    user = _login_user_with_totp()
    mock_db.query.return_value.filter.return_value.first.return_value = user
    context = MagicMock()
    request = auth_pb2.LoginRequest(email="a@b.com", password="pw")

    await auth_service.Login(request, context)

    mock_db.add.assert_not_called()
    mock_db.commit.assert_not_called()


@pytest.mark.asyncio
async def test_login_with_totp_enabled_mfa_token_has_expected_claims(
    auth_service, mock_db
):
    from config.config import JWT_SECRET

    user = _login_user_with_totp()
    mock_db.query.return_value.filter.return_value.first.return_value = user
    context = MagicMock()
    request = auth_pb2.LoginRequest(email="a@b.com", password="pw")

    response = await auth_service.Login(request, context)

    payload = jwt.decode(response.mfa_token, JWT_SECRET, algorithms=["HS256"])
    assert payload["typ"] == "mfa_challenge"
    assert payload["sub"] == str(user.id)
    assert "jti" in payload


@pytest.mark.asyncio
async def test_refresh_success(auth_service, mock_db):
    user = User(
        id=uuid.uuid4(), email="test@example.com", role=UserRole.viewer, is_active=True
    )
    token = RefreshToken(
        token_hash=hashlib.sha256("valid_token".encode()).hexdigest(),
        user=user,
        revoked=False,
        expires_at=datetime.now(timezone.utc) + timedelta(days=1),
    )
    mock_db.query.return_value.filter.return_value.first.return_value = token

    request = auth_pb2.RefreshRequest(refresh_token="valid_token")
    context = MagicMock()

    response = await auth_service.Refresh(request, context)
    assert response.access_token != ""


def _rotation_fixture(mock_db, *, revoked=False, session_revoked=False, legacy=False):
    user = User(
        id=uuid.uuid4(), email="test@example.com", role=UserRole.viewer, is_active=True
    )
    session = UserSession(id=uuid.uuid4(), user_id=user.id)
    if session_revoked:
        session.revoked_at = datetime.now(timezone.utc)
    token = RefreshToken(
        id=uuid.uuid4(),
        user_id=user.id,
        token_hash=hashlib.sha256("old_token".encode()).hexdigest(),
        user=user,
        revoked=revoked,
        expires_at=datetime.now(timezone.utc) + timedelta(days=3),
    )
    if not legacy:
        token.session = session
        token.session_id = session.id
    mock_db.query.return_value.filter.return_value.first.return_value = token
    return user, session, token


def _replaced_by(token, seconds_ago, successor_seconds_ago=None):
    """Mark `token` as rotated `seconds_ago` (replaced_at); successor created
    `successor_seconds_ago` ago (defaults to the same instant)."""
    now = datetime.now(timezone.utc)
    if successor_seconds_ago is None:
        successor_seconds_ago = seconds_ago
    token.replaced_by = RefreshToken(
        id=uuid.uuid4(),
        user_id=token.user_id,
        token_hash="newer",
        expires_at=token.expires_at,
        created_at=now - timedelta(seconds=successor_seconds_ago),
    )
    token.replaced_at = now - timedelta(seconds=seconds_ago)


@pytest.mark.asyncio
async def test_refresh_rotates_token_and_returns_new_refresh_token(
    auth_service, mock_db
):
    _, session, token = _rotation_fixture(mock_db)
    context = MagicMock()

    response = await auth_service.Refresh(
        auth_pb2.RefreshRequest(refresh_token="old_token"), context
    )

    assert response.access_token != ""
    assert response.refresh_token != ""
    assert token.revoked is True
    assert token.replaced_at is not None
    new_tokens = _added(mock_db, RefreshToken)
    assert len(new_tokens) == 1
    assert new_tokens[0].session_id == session.id
    assert (
        new_tokens[0].token_hash
        == hashlib.sha256(response.refresh_token.encode()).hexdigest()
    )


@pytest.mark.asyncio
async def test_refresh_reuse_outside_grace_window_kills_session(auth_service, mock_db):
    user, session, token = _rotation_fixture(mock_db, revoked=True)
    _replaced_by(token, 20)
    context = MagicMock()

    with patch("grpc_services.auth.mark_session_revoked") as mock_mark:
        await auth_service.Refresh(
            auth_pb2.RefreshRequest(refresh_token="old_token"), context
        )

    context.set_code.assert_called_with(grpc.StatusCode.UNAUTHENTICATED)
    assert session.revoked_at is not None
    assert session.revoke_reason == "reuse_detected"
    logs = _added(mock_db, AuditLog)
    assert [log.action for log in logs] == ["session.reuse_detected"]
    assert logs[0].target_id == str(session.id)
    mock_mark.assert_called_once_with(str(session.id))
    assert _added(mock_db, RefreshToken) == []
    mock_db.commit.assert_called_once()


@pytest.mark.asyncio
async def test_refresh_reuse_grace_window_does_not_slide_on_repeated_retries(
    auth_service, mock_db
):
    # Original rotation was 20s ago, but a grace retry minted a successor 2s ago.
    # The window is anchored to replaced_at, so this must still kill the session.
    _, session, token = _rotation_fixture(mock_db, revoked=True)
    _replaced_by(token, 20, successor_seconds_ago=2)
    context = MagicMock()

    with patch("grpc_services.auth.mark_session_revoked") as mock_mark:
        await auth_service.Refresh(
            auth_pb2.RefreshRequest(refresh_token="old_token"), context
        )

    context.set_code.assert_called_with(grpc.StatusCode.UNAUTHENTICATED)
    assert session.revoked_at is not None
    assert session.revoke_reason == "reuse_detected"
    mock_mark.assert_called_once_with(str(session.id))
    assert _added(mock_db, RefreshToken) == []


@pytest.mark.asyncio
async def test_refresh_reuse_inside_grace_window_mints_new_pair_without_killing_session(
    auth_service, mock_db
):
    _, session, token = _rotation_fixture(mock_db, revoked=True)
    _replaced_by(token, 3)
    context = MagicMock()

    with patch("grpc_services.auth.mark_session_revoked") as mock_mark:
        response = await auth_service.Refresh(
            auth_pb2.RefreshRequest(refresh_token="old_token"), context
        )

    assert response.access_token != ""
    assert response.refresh_token != ""
    assert session.revoked_at is None
    mock_mark.assert_not_called()
    assert len(_added(mock_db, RefreshToken)) == 1


@pytest.mark.asyncio
async def test_refresh_rejects_token_whose_session_is_revoked(auth_service, mock_db):
    _rotation_fixture(mock_db, session_revoked=True)
    context = MagicMock()

    await auth_service.Refresh(
        auth_pb2.RefreshRequest(refresh_token="old_token"), context
    )

    context.set_code.assert_called_with(grpc.StatusCode.UNAUTHENTICATED)
    assert _added(mock_db, RefreshToken) == []


@pytest.mark.asyncio
async def test_refresh_backfills_session_for_legacy_token(auth_service, mock_db):
    _, _, token = _rotation_fixture(mock_db, legacy=True)
    assert token.session_id is None
    context = MagicMock()

    response = await auth_service.Refresh(
        auth_pb2.RefreshRequest(refresh_token="old_token"), context
    )

    assert response.refresh_token != ""
    sessions = _added(mock_db, UserSession)
    assert len(sessions) == 1
    assert token.session_id is not None
    assert token.session_id == sessions[0].id
    assert _added(mock_db, RefreshToken)[0].session_id == sessions[0].id


@pytest.mark.asyncio
async def test_refresh_inherits_absolute_expiry_from_original_session(
    auth_service, mock_db
):
    _, _, token = _rotation_fixture(mock_db)
    original_expiry = token.expires_at
    context = MagicMock()

    await auth_service.Refresh(
        auth_pb2.RefreshRequest(refresh_token="old_token"), context
    )

    assert _added(mock_db, RefreshToken)[0].expires_at == original_expiry


@pytest.mark.asyncio
async def test_refresh_revoked_token(auth_service, mock_db):
    token = RefreshToken(
        revoked=True, expires_at=datetime.now(timezone.utc) + timedelta(days=1)
    )
    mock_db.query.return_value.filter.return_value.first.return_value = token

    request = auth_pb2.RefreshRequest(refresh_token="revoked_token")
    context = MagicMock()

    await auth_service.Refresh(request, context)
    context.set_code.assert_called_with(grpc.StatusCode.UNAUTHENTICATED)


@pytest.mark.asyncio
async def test_logout(auth_service, mock_db):
    token = RefreshToken(token_hash="hash", revoked=False)
    mock_db.query.return_value.filter.return_value.first.return_value = token

    request = auth_pb2.LogoutRequest(refresh_token="token")
    context = MagicMock()

    response = await auth_service.Logout(request, context)
    assert response.success is True
    assert token.revoked is True
    mock_db.commit.assert_called_once()


@pytest.mark.asyncio
async def test_refresh_exception(auth_service, mock_db):
    mock_db.query.side_effect = Exception("Serious DB failure")

    request = auth_pb2.RefreshRequest(refresh_token="any")
    context = MagicMock()

    await auth_service.Refresh(request, context)
    context.set_code.assert_called_with(grpc.StatusCode.INTERNAL)


@pytest.mark.asyncio
async def test_logout_db_error(auth_service, mock_db):
    token = RefreshToken(token_hash="hash", revoked=False)
    mock_db.query.return_value.filter.return_value.first.return_value = token
    mock_db.commit.side_effect = Exception("DB commit fail")

    request = auth_pb2.LogoutRequest(refresh_token="token")
    context = MagicMock()

    response = await auth_service.Logout(request, context)
    assert response.success is False
    context.set_code.assert_called_with(grpc.StatusCode.INTERNAL)
    mock_db.rollback.assert_called_once()


@pytest.mark.asyncio
async def test_logout_exception(auth_service, mock_db):
    mock_db.query.side_effect = Exception("Query fail")

    request = auth_pb2.LogoutRequest(refresh_token="token")
    context = MagicMock()

    response = await auth_service.Logout(request, context)
    assert response.success is False
    context.set_code.assert_called_with(grpc.StatusCode.INTERNAL)


@pytest.mark.asyncio
async def test_setup_password_success(auth_service, mock_db):
    company = Workspace(id=uuid.uuid4(), name="Acme Corp")
    user = User(
        id=uuid.uuid4(),
        workspace=company,
        workspace_id=company.id,
        email="owner@example.com",
        password_hash=hash_password("placeholder"),
        role=UserRole.owner,
        is_active=False,
        activation_status=UserActivationStatus.pending_activation,
    )
    invitation = OnboardingInvitation(
        user=user,
        token_hash=hash_token("aegis_inv_valid"),
        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
    )
    mock_db.query.return_value.options.return_value.filter.return_value.first.return_value = invitation
    mock_db.query.return_value.filter.return_value.all.return_value = [
        WorkspaceMembership(
            user_id=user.id,
            workspace_id=company.id,
            role=UserRole.owner,
            workspace=company,
        )
    ]

    request = auth_pb2.SetupPasswordRequest(
        invitation_token="aegis_inv_valid",
        new_password="NewStrongPassword123!",
    )
    context = MagicMock()

    with patch(
        "grpc_services.auth.generate_agent_token", return_value=VALID_AGENT_TOKEN
    ):
        response = await auth_service.SetupPassword(request, context)

    assert response.access_token != ""
    assert response.refresh_token != ""
    assert response.agent_token == VALID_AGENT_TOKEN
    assert company.deployment_token == hash_token(VALID_AGENT_TOKEN)
    assert user.is_active is True
    assert user.activation_status == UserActivationStatus.active
    assert verify_password("NewStrongPassword123!", user.password_hash)
    assert invitation.used_at is not None
    mock_db.commit.assert_called_once()
    assert response.HasField("expires_at")
    expires_at = response.expires_at.ToDatetime(tzinfo=timezone.utc)
    assert company.deployment_token_expires_at == expires_at


@pytest.mark.asyncio
async def test_setup_password_collaborator_does_not_return_agent_token(
    auth_service, mock_db
):
    company = Workspace(id=uuid.uuid4(), name="Acme Corp")
    user = User(
        id=uuid.uuid4(),
        workspace=company,
        workspace_id=company.id,
        email="viewer@example.com",
        password_hash=hash_password("placeholder"),
        role=UserRole.viewer,
        is_active=False,
        activation_status=UserActivationStatus.pending_activation,
    )
    invitation = OnboardingInvitation(
        user=user,
        token_hash=hash_token("aegis_inv_viewer"),
        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
    )
    mock_db.query.return_value.options.return_value.filter.return_value.first.return_value = invitation
    mock_db.query.return_value.filter.return_value.all.return_value = [
        WorkspaceMembership(
            user_id=user.id,
            workspace_id=company.id,
            role=UserRole.viewer,
            workspace=company,
        )
    ]

    request = auth_pb2.SetupPasswordRequest(
        invitation_token="aegis_inv_viewer",
        new_password="NewStrongPassword123!",
    )
    context = MagicMock()

    response = await auth_service.SetupPassword(request, context)

    assert response.access_token != ""
    assert response.refresh_token != ""
    assert response.agent_token == ""
    assert company.deployment_token is None
    assert user.is_active is True
    assert user.activation_status == UserActivationStatus.active
    assert verify_password("NewStrongPassword123!", user.password_hash)
    assert invitation.used_at is not None
    mock_db.commit.assert_called_once()
    assert response.HasField("expires_at") is False


@pytest.mark.asyncio
async def test_setup_password_invalid_token(auth_service, mock_db):
    mock_db.query.return_value.options.return_value.filter.return_value.first.return_value = None

    request = auth_pb2.SetupPasswordRequest(
        invitation_token="missing",
        new_password="NewStrongPassword123!",
    )
    context = MagicMock()

    response = await auth_service.SetupPassword(request, context)

    assert response.access_token == ""
    context.set_code.assert_called_with(grpc.StatusCode.UNAUTHENTICATED)


@pytest.mark.asyncio
async def test_setup_password_used_token(auth_service, mock_db):
    user = User(
        id=uuid.uuid4(),
        email="owner@example.com",
        password_hash=hash_password("placeholder"),
        role=UserRole.owner,
        is_active=False,
        activation_status=UserActivationStatus.pending_activation,
    )
    invitation = OnboardingInvitation(
        user=user,
        token_hash=hash_token("aegis_inv_used"),
        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
        used_at=datetime.now(timezone.utc),
    )
    mock_db.query.return_value.options.return_value.filter.return_value.first.return_value = invitation

    request = auth_pb2.SetupPasswordRequest(
        invitation_token="aegis_inv_used",
        new_password="NewStrongPassword123!",
    )
    context = MagicMock()

    response = await auth_service.SetupPassword(request, context)

    assert response.access_token == ""
    context.set_code.assert_called_with(grpc.StatusCode.UNAUTHENTICATED)


@pytest.mark.asyncio
async def test_setup_password_non_pending_user(auth_service, mock_db):
    company = Workspace(id=uuid.uuid4(), name="Acme Corp")
    user = User(
        id=uuid.uuid4(),
        workspace=company,
        workspace_id=company.id,
        email="owner@example.com",
        password_hash=hash_password("existing"),
        role=UserRole.owner,
        is_active=True,
        activation_status=UserActivationStatus.active,
    )
    invitation = OnboardingInvitation(
        user=user,
        token_hash=hash_token("aegis_inv_active"),
        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
    )
    mock_db.query.return_value.options.return_value.filter.return_value.first.return_value = invitation

    request = auth_pb2.SetupPasswordRequest(
        invitation_token="aegis_inv_active",
        new_password="NewStrongPassword123!",
    )
    context = MagicMock()

    response = await auth_service.SetupPassword(request, context)

    assert response.access_token == ""
    context.set_code.assert_called_with(grpc.StatusCode.UNAUTHENTICATED)


def _active_user():
    ws = Workspace(id=uuid.uuid4(), name="Acme Corp")
    return User(
        id=uuid.uuid4(),
        workspace=ws,
        workspace_id=ws.id,
        name="Jane",
        email="jane@example.com",
        password_hash=hash_password("old"),
        role=UserRole.owner,
        is_active=True,
        activation_status=UserActivationStatus.active,
    )


async def _drain_background_tasks():
    pending = asyncio.all_tasks() - {asyncio.current_task()}
    if pending:
        await asyncio.gather(*pending, return_exceptions=True)


@pytest.mark.asyncio
async def test_forgot_password_known_active_user_sends_email(auth_service, mock_db):
    user = _active_user()
    mock_db.query.return_value.options.return_value.filter.return_value.first.return_value = user
    mock_db.query.return_value.filter.return_value.all.return_value = []
    context = MagicMock()

    with patch("grpc_services.auth.send_password_reset_email") as send:
        response = await auth_service.ForgotPassword(
            auth_pb2.ForgotPasswordRequest(email=" Jane@Example.com "), context
        )
        await _drain_background_tasks()

    send.assert_called_once()
    kwargs = send.call_args.kwargs
    assert kwargs["user_email"] == "jane@example.com"
    assert kwargs["workspace_name"] == "Acme Corp"
    mock_db.add.assert_called_once()
    assert isinstance(mock_db.add.call_args.args[0], PasswordResetToken)
    assert response == auth_pb2.ForgotPasswordResponse()
    context.set_code.assert_not_called()


@pytest.mark.asyncio
async def test_forgot_password_unknown_email_is_silent(auth_service, mock_db):
    mock_db.query.return_value.options.return_value.filter.return_value.first.return_value = None
    context = MagicMock()

    with patch("grpc_services.auth.send_password_reset_email") as send:
        response = await auth_service.ForgotPassword(
            auth_pb2.ForgotPasswordRequest(email="nobody@example.com"), context
        )
        await _drain_background_tasks()

    send.assert_not_called()
    mock_db.add.assert_not_called()
    assert response == auth_pb2.ForgotPasswordResponse()
    context.set_code.assert_not_called()


@pytest.mark.asyncio
async def test_forgot_password_inactive_user_is_silent(auth_service, mock_db):
    user = _active_user()
    user.is_active = False
    mock_db.query.return_value.options.return_value.filter.return_value.first.return_value = user
    context = MagicMock()

    with patch("grpc_services.auth.send_password_reset_email") as send:
        response = await auth_service.ForgotPassword(
            auth_pb2.ForgotPasswordRequest(email="jane@example.com"), context
        )
        await _drain_background_tasks()

    send.assert_not_called()
    mock_db.add.assert_not_called()
    assert response == auth_pb2.ForgotPasswordResponse()
    context.set_code.assert_not_called()


@pytest.mark.asyncio
async def test_forgot_password_invalidates_prior_unused_token(auth_service, mock_db):
    user = _active_user()
    prior = PasswordResetToken(
        user_id=user.id,
        token_hash=hash_token("old"),
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=30),
    )
    mock_db.query.return_value.options.return_value.filter.return_value.first.return_value = user
    mock_db.query.return_value.filter.return_value.all.return_value = [prior]

    with patch("grpc_services.auth.send_password_reset_email"):
        await auth_service.ForgotPassword(
            auth_pb2.ForgotPasswordRequest(email="jane@example.com"), MagicMock()
        )
        await _drain_background_tasks()

    assert prior.used_at is not None


@pytest.mark.asyncio
async def test_forgot_password_response_does_not_touch_the_database(auth_service):
    def blocking_db_work(_email):
        time.sleep(0.3)
        return None

    with patch.object(
        auth_service, "_forgot_password_db_sync", side_effect=blocking_db_work
    ) as db_sync:
        response = await asyncio.wait_for(
            auth_service.ForgotPassword(
                auth_pb2.ForgotPasswordRequest(email="jane@example.com"), MagicMock()
            ),
            timeout=0.05,
        )
        assert response == auth_pb2.ForgotPasswordResponse()
        await _drain_background_tasks()

    db_sync.assert_called_once_with("jane@example.com")


@pytest.mark.asyncio
async def test_forgot_password_lookup_is_case_insensitive(auth_service, reset_db):
    auth_service._session_factory = reset_db
    with reset_db() as db:
        ws = Workspace(id=uuid.uuid4(), name="Acme Corp")
        db.add(
            User(
                id=uuid.uuid4(),
                workspace=ws,
                workspace_id=ws.id,
                name="Jane",
                email="Jane@Acme.com",  # stored with uppercase characters
                password_hash=hash_password("old"),
                role=UserRole.owner,
                is_active=True,
                activation_status=UserActivationStatus.active,
            )
        )
        db.commit()

    with patch("grpc_services.auth.send_password_reset_email") as send:
        await auth_service.ForgotPassword(
            auth_pb2.ForgotPasswordRequest(email=" jANE@acme.COM "), MagicMock()
        )
        await _drain_background_tasks()

    send.assert_called_once()
    assert send.call_args.kwargs["user_email"] == "Jane@Acme.com"


# Note: this is now a special case of the broader property proven by
# test_forgot_password_response_does_not_touch_the_database.
@pytest.mark.asyncio
async def test_forgot_password_does_not_wait_on_email_send(auth_service, mock_db):
    user = _active_user()
    mock_db.query.return_value.options.return_value.filter.return_value.first.return_value = user
    mock_db.query.return_value.filter.return_value.all.return_value = []

    def slow_send(**_kwargs):
        time.sleep(0.3)
        return True

    with patch("grpc_services.auth.send_password_reset_email", side_effect=slow_send):
        response = await asyncio.wait_for(
            auth_service.ForgotPassword(
                auth_pb2.ForgotPasswordRequest(email="jane@example.com"), MagicMock()
            ),
            timeout=0.1,
        )
        assert response == auth_pb2.ForgotPasswordResponse()
        # Let the slow background send finish so nothing leaks into other tests.
        await _drain_background_tasks()


# --- ResetPassword -----------------------------------------------------------

INVALID_RESET_DETAILS = "Invalid or expired reset token"


@pytest.fixture
def reset_db():
    from sqlalchemy import create_engine, event
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool
    from models import Base

    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )

    @event.listens_for(engine, "connect")
    def enable_foreign_keys(connection, _):
        connection.execute("PRAGMA foreign_keys=ON")

    Base.metadata.create_all(engine)
    yield sessionmaker(engine, expire_on_commit=False)
    engine.dispose()


def _seed_reset(
    factory, raw_token="reset-tok", *, used=False, expired=False, active=True
):
    """Persist an active user, a reset token and one non-revoked refresh token."""
    now = datetime.now(timezone.utc)
    with factory() as db:
        ws = Workspace(id=uuid.uuid4(), name="Acme Corp")
        user = User(
            id=uuid.uuid4(),
            workspace=ws,
            workspace_id=ws.id,
            name="Jane",
            email="jane@example.com",
            password_hash=hash_password("old-password"),
            role=UserRole.owner,
            is_active=active,
            activation_status=UserActivationStatus.active,
        )
        db.add(user)
        db.flush()
        db.add(
            PasswordResetToken(
                user_id=user.id,
                token_hash=hash_token(raw_token),
                expires_at=now
                + (timedelta(hours=-1) if expired else timedelta(hours=1)),
                used_at=now if used else None,
            )
        )
        db.add(
            RefreshToken(
                user_id=user.id,
                token_hash=hash_token("refresh-1"),
                expires_at=now + timedelta(days=1),
                revoked=False,
            )
        )
        db.commit()
        return user.id


def _reset_state(factory, user_id):
    with factory() as db:
        user = db.get(User, user_id)
        tok = db.query(PasswordResetToken).filter_by(user_id=user_id).one()
        refresh = db.query(RefreshToken).filter_by(user_id=user_id).one()
        return user.password_hash, tok.used_at, refresh.revoked


@pytest.mark.asyncio
async def test_reset_password_success(auth_service, reset_db):
    auth_service._session_factory = reset_db
    user_id = _seed_reset(reset_db)
    context = MagicMock()

    response = await auth_service.ResetPassword(
        auth_pb2.ResetPasswordRequest(token="reset-tok", new_password="NewPassw0rd!"),
        context,
    )

    pw_hash, used_at, revoked = _reset_state(reset_db, user_id)
    assert response.success is True
    assert verify_password("NewPassw0rd!", pw_hash)
    assert used_at is not None
    assert revoked is True  # real RefreshToken row bulk-revoked
    context.set_code.assert_not_called()


@pytest.mark.asyncio
async def test_reset_password_token_cannot_be_reused(auth_service, reset_db):
    auth_service._session_factory = reset_db
    user_id = _seed_reset(reset_db)

    first = await auth_service.ResetPassword(
        auth_pb2.ResetPasswordRequest(token="reset-tok", new_password="NewPassw0rd!"),
        MagicMock(),
    )
    assert first.success is True

    context = MagicMock()
    second = await auth_service.ResetPassword(
        auth_pb2.ResetPasswordRequest(token="reset-tok", new_password="Attacker123!"),
        context,
    )

    pw_hash, _, _ = _reset_state(reset_db, user_id)
    assert second.success is False
    context.set_code.assert_called_with(grpc.StatusCode.UNAUTHENTICATED)
    context.set_details.assert_called_with(INVALID_RESET_DETAILS)
    assert verify_password("NewPassw0rd!", pw_hash)
    assert not verify_password("Attacker123!", pw_hash)


@pytest.mark.asyncio
async def test_reset_password_inactive_user_at_consumption(auth_service, reset_db):
    auth_service._session_factory = reset_db
    user_id = _seed_reset(reset_db)
    # Deactivated after the token was issued.
    with reset_db() as db:
        db.get(User, user_id).is_active = False
        db.commit()
    context = MagicMock()

    response = await auth_service.ResetPassword(
        auth_pb2.ResetPasswordRequest(token="reset-tok", new_password="NewPassw0rd!"),
        context,
    )

    pw_hash, used_at, revoked = _reset_state(reset_db, user_id)
    assert response.success is False
    context.set_code.assert_called_with(grpc.StatusCode.UNAUTHENTICATED)
    context.set_details.assert_called_with(INVALID_RESET_DETAILS)
    assert verify_password("old-password", pw_hash)  # password_hash unchanged
    assert used_at is None
    assert revoked is False


@pytest.mark.asyncio
async def test_reset_password_non_active_status_at_consumption(auth_service, reset_db):
    auth_service._session_factory = reset_db
    user_id = _seed_reset(reset_db)
    with reset_db() as db:
        db.get(
            User, user_id
        ).activation_status = UserActivationStatus.pending_activation
        db.commit()
    context = MagicMock()

    response = await auth_service.ResetPassword(
        auth_pb2.ResetPasswordRequest(token="reset-tok", new_password="NewPassw0rd!"),
        context,
    )

    pw_hash, _, _ = _reset_state(reset_db, user_id)
    assert response.success is False
    context.set_code.assert_called_with(grpc.StatusCode.UNAUTHENTICATED)
    context.set_details.assert_called_with(INVALID_RESET_DETAILS)
    assert verify_password("old-password", pw_hash)


@pytest.mark.asyncio
async def test_reset_password_invalid_or_missing_token(auth_service, mock_db):
    mock_db.query.return_value.options.return_value.filter.return_value.first.return_value = None
    context = MagicMock()

    response = await auth_service.ResetPassword(
        auth_pb2.ResetPasswordRequest(token="missing", new_password="NewPassw0rd!"),
        context,
    )

    assert response.success is False
    context.set_code.assert_called_with(grpc.StatusCode.UNAUTHENTICATED)
    context.set_details.assert_called_with(INVALID_RESET_DETAILS)


@pytest.mark.asyncio
async def test_reset_password_used_token(auth_service, mock_db):
    user = _active_user()
    token = PasswordResetToken(
        user=user,
        token_hash=hash_token("used"),
        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
        used_at=datetime.now(timezone.utc),
    )
    mock_db.query.return_value.options.return_value.filter.return_value.first.return_value = token
    old_hash = user.password_hash
    context = MagicMock()

    response = await auth_service.ResetPassword(
        auth_pb2.ResetPasswordRequest(token="used", new_password="NewPassw0rd!"),
        context,
    )

    assert response.success is False
    context.set_code.assert_called_with(grpc.StatusCode.UNAUTHENTICATED)
    context.set_details.assert_called_with(INVALID_RESET_DETAILS)
    assert user.password_hash == old_hash


@pytest.mark.asyncio
async def test_reset_password_expired_token(auth_service, mock_db):
    user = _active_user()
    token = PasswordResetToken(
        user=user,
        token_hash=hash_token("expired"),
        expires_at=datetime.now(timezone.utc) - timedelta(minutes=1),
    )
    mock_db.query.return_value.options.return_value.filter.return_value.first.return_value = token
    old_hash = user.password_hash
    context = MagicMock()

    response = await auth_service.ResetPassword(
        auth_pb2.ResetPasswordRequest(token="expired", new_password="NewPassw0rd!"),
        context,
    )

    assert response.success is False
    context.set_code.assert_called_with(grpc.StatusCode.UNAUTHENTICATED)
    context.set_details.assert_called_with(INVALID_RESET_DETAILS)
    assert user.password_hash == old_hash


def test_generate_access_token_includes_session_id(auth_service):
    user = User(
        id=uuid.uuid4(),
        email="a@b.com",
        role=UserRole.owner,
        workspace_id=uuid.uuid4(),
    )
    token = auth_service._generate_access_token(user, session_id="session-xyz")
    payload = jwt.decode(token, options={"verify_signature": False})
    assert payload["session_id"] == "session-xyz"


def test_generate_access_token_session_id_optional(auth_service):
    user = User(
        id=uuid.uuid4(),
        email="a@b.com",
        role=UserRole.owner,
        workspace_id=uuid.uuid4(),
    )
    token = auth_service._generate_access_token(user)
    payload = jwt.decode(token, options={"verify_signature": False})
    assert payload.get("session_id") is None


# ---------------------------------------------------------------------------
# Session management: ListSessions / RevokeSession / RevokeOtherSessions
# ---------------------------------------------------------------------------


def _identity(user_id, session_id=None):
    ident = {
        "user_id": str(user_id),
        "workspace_id": str(uuid.uuid4()),
        "role": "owner",
    }
    if session_id is not None:
        ident["session_id"] = str(session_id)
    return ident


def _make_session(user_id, **kw):
    return UserSession(id=uuid.uuid4(), user_id=user_id, **kw)


@pytest.mark.asyncio
async def test_list_sessions_marks_current_session(auth_service, mock_db):
    user_id = uuid.uuid4()
    now = datetime.now(timezone.utc)
    current = _make_session(
        user_id,
        device_name="Mac",
        browser="Chrome",
        os="macOS",
        created_at=now,
        last_active_at=now,
    )
    other = _make_session(user_id, created_at=now, last_active_at=now)
    mock_db.query.return_value.filter.return_value.order_by.return_value.all.return_value = [
        current,
        other,
    ]

    with patch("grpc_services.utils.get_identity") as mock_get_id:
        mock_get_id.return_value = _identity(user_id, current.id)
        response = await auth_service.ListSessions(
            auth_pb2.ListSessionsRequest(), MagicMock()
        )

    by_id = {s.id: s for s in response.sessions}
    assert len(by_id) == 2
    assert by_id[str(current.id)].is_current is True
    assert by_id[str(current.id)].device_name == "Mac"
    assert by_id[str(current.id)].created_at == now.isoformat()
    assert by_id[str(other.id)].is_current is False
    assert by_id[str(other.id)].device_name == ""


@pytest.mark.asyncio
async def test_revoke_session_rejects_session_belonging_to_another_user(
    auth_service, mock_db
):
    user_id = uuid.uuid4()
    foreign = _make_session(uuid.uuid4())
    mock_db.get.return_value = foreign
    context = MagicMock()

    with (
        patch("grpc_services.utils.get_identity") as mock_get_id,
        patch("grpc_services.auth.mark_session_revoked") as mock_mark,
    ):
        mock_get_id.return_value = _identity(user_id, uuid.uuid4())
        response = await auth_service.RevokeSession(
            auth_pb2.RevokeSessionRequest(session_id=str(foreign.id)), context
        )

    assert response.success is False
    context.set_code.assert_called_with(grpc.StatusCode.PERMISSION_DENIED)
    assert foreign.revoked_at is None
    mock_mark.assert_not_called()
    mock_db.commit.assert_not_called()


@pytest.mark.asyncio
async def test_revoke_session_can_revoke_the_current_session(auth_service, mock_db):
    user_id = uuid.uuid4()
    session = _make_session(user_id)
    mock_db.get.return_value = session

    with (
        patch("grpc_services.utils.get_identity") as mock_get_id,
        patch("grpc_services.auth.mark_session_revoked") as mock_mark,
    ):
        mock_get_id.return_value = _identity(user_id, session.id)
        response = await auth_service.RevokeSession(
            auth_pb2.RevokeSessionRequest(session_id=str(session.id)), MagicMock()
        )

    assert response.success is True
    assert session.revoked_at is not None
    assert session.revoke_reason == "user_revoke"
    mock_mark.assert_called_once_with(str(session.id))
    audits = _added(mock_db, AuditLog)
    assert len(audits) == 1
    assert audits[0].action == "session.revoked"
    assert audits[0].target_id == str(session.id)
    mock_db.commit.assert_called_once()


@pytest.mark.asyncio
async def test_revoke_session_is_idempotent_and_validates_uuid(auth_service, mock_db):
    user_id = uuid.uuid4()
    session = _make_session(user_id)
    session.revoked_at = datetime.now(timezone.utc)
    mock_db.get.return_value = session

    with (
        patch("grpc_services.utils.get_identity") as mock_get_id,
        patch("grpc_services.auth.mark_session_revoked") as mock_mark,
    ):
        mock_get_id.return_value = _identity(user_id)
        response = await auth_service.RevokeSession(
            auth_pb2.RevokeSessionRequest(session_id=str(session.id)), MagicMock()
        )
        assert response.success is True
        mock_mark.assert_not_called()
        assert _added(mock_db, AuditLog) == []

        context = MagicMock()
        bad = await auth_service.RevokeSession(
            auth_pb2.RevokeSessionRequest(session_id="not-a-uuid"), context
        )
        assert bad.success is False
        context.set_code.assert_called_with(grpc.StatusCode.INVALID_ARGUMENT)


@pytest.mark.asyncio
async def test_revoke_other_sessions_returns_zero_when_only_current_session_exists(
    auth_service, mock_db
):
    user_id = uuid.uuid4()
    current = _make_session(user_id)
    # The DB query excludes the current session, so nothing comes back.
    mock_db.query.return_value.filter.return_value.all.return_value = []

    with (
        patch("grpc_services.utils.get_identity") as mock_get_id,
        patch("grpc_services.auth.mark_session_revoked") as mock_mark,
    ):
        mock_get_id.return_value = _identity(user_id, current.id)
        response = await auth_service.RevokeOtherSessions(
            auth_pb2.RevokeOtherSessionsRequest(), MagicMock()
        )

    assert response.revoked_count == 0
    assert current.revoked_at is None
    mock_mark.assert_not_called()


@pytest.mark.asyncio
async def test_revoke_other_sessions_revokes_all_but_current(auth_service, mock_db):
    user_id = uuid.uuid4()
    current = _make_session(user_id)
    others = [_make_session(user_id), _make_session(user_id)]
    mock_db.query.return_value.filter.return_value.all.return_value = others

    with (
        patch("grpc_services.utils.get_identity") as mock_get_id,
        patch("grpc_services.auth.mark_session_revoked") as mock_mark,
    ):
        mock_get_id.return_value = _identity(user_id, current.id)
        response = await auth_service.RevokeOtherSessions(
            auth_pb2.RevokeOtherSessionsRequest(), MagicMock()
        )

    assert response.revoked_count == 2
    assert current.revoked_at is None
    for s in others:
        assert s.revoked_at is not None
        assert s.revoke_reason == "user_revoke_others"
    assert {c.args[0] for c in mock_mark.call_args_list} == {str(s.id) for s in others}
    assert len(_added(mock_db, AuditLog)) == 2
    mock_db.commit.assert_called_once()


@pytest.mark.asyncio
async def test_revoke_other_sessions_commits_even_if_redis_marking_fails(
    auth_service, mock_db
):
    user_id = uuid.uuid4()
    others = [_make_session(user_id), _make_session(user_id)]
    mock_db.query.return_value.filter.return_value.all.return_value = others

    with (
        patch("grpc_services.utils.get_identity") as mock_get_id,
        patch(
            "grpc_services.auth.mark_session_revoked",
            side_effect=RuntimeError("redis down"),
        ),
    ):
        mock_get_id.return_value = _identity(user_id, uuid.uuid4())
        response = await auth_service.RevokeOtherSessions(
            auth_pb2.RevokeOtherSessionsRequest(), MagicMock()
        )

    assert response.revoked_count == 2
    assert all(s.revoked_at is not None for s in others)
    mock_db.commit.assert_called_once()


# ---------------------------------------------------------------------------
# UpdatePassword / Logout session revocation
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_update_password_revokes_other_sessions_keeps_current(
    auth_service, mock_db
):
    user = _login_user()
    user.password_hash = hash_password("old-password")
    current = _make_session(user.id)
    other = _make_session(user.id)
    mock_db.query.return_value.filter.return_value.first.return_value = user
    # The revoke query excludes the current session, so only `other` comes back.
    mock_db.query.return_value.filter.return_value.all.return_value = [other]
    identity = _identity(user.id, current.id)
    identity["workspace_id"] = str(user.workspace_id)

    with (
        patch("grpc_services.utils.get_identity") as mock_get_id,
        patch("grpc_services.auth.mark_session_revoked") as mock_mark,
    ):
        mock_get_id.return_value = identity
        response = await auth_service.UpdatePassword(
            auth_pb2.UpdatePasswordRequest(
                old_password="old-password", new_password="new-password-123"
            ),
            MagicMock(),
        )

    assert response.success is True
    assert verify_password("new-password-123", user.password_hash)
    assert other.revoked_at is not None
    assert other.revoke_reason == "password_change"
    assert current.revoked_at is None
    mock_mark.assert_called_once_with(str(other.id))
    audits = {a.action: a for a in _added(mock_db, AuditLog)}
    assert "password.changed" in audits
    changed = audits["password.changed"]
    assert changed.user_id == user.id
    assert changed.workspace_id == user.workspace_id
    assert changed.target_type == "user"
    assert changed.target_id == str(user.id)
    mock_db.commit.assert_called_once()


@pytest.mark.asyncio
async def test_logout_revokes_whole_session_not_just_one_token(auth_service, mock_db):
    user_id = uuid.uuid4()
    session = _make_session(user_id)
    token = RefreshToken(
        token_hash="hash", revoked=False, user_id=user_id, session_id=session.id
    )
    mock_db.query.return_value.filter.return_value.first.return_value = token
    mock_db.get.return_value = session

    with patch("grpc_services.auth.mark_session_revoked") as mock_mark:
        response = await auth_service.Logout(
            auth_pb2.LogoutRequest(refresh_token="token"), MagicMock()
        )

    assert response.success is True
    assert session.revoked_at is not None
    assert session.revoke_reason == "user_logout"
    mock_mark.assert_called_once_with(str(session.id))
    # All refresh tokens of the session are revoked with one bulk UPDATE.
    mock_db.query.return_value.filter.return_value.update.assert_called_once_with(
        {RefreshToken.revoked: True}, synchronize_session=False
    )
    mock_db.commit.assert_called_once()


@pytest.mark.asyncio
async def test_logout_legacy_token_without_session_revokes_only_that_token(
    auth_service, mock_db
):
    token = RefreshToken(
        token_hash="hash", revoked=False, user_id=uuid.uuid4(), session_id=None
    )
    mock_db.query.return_value.filter.return_value.first.return_value = token

    with patch("grpc_services.auth.mark_session_revoked") as mock_mark:
        response = await auth_service.Logout(
            auth_pb2.LogoutRequest(refresh_token="token"), MagicMock()
        )

    assert response.success is True
    assert token.revoked is True
    mock_mark.assert_not_called()
    mock_db.get.assert_not_called()
    mock_db.commit.assert_called_once()


# ---------------------------------------------------------------------------
# Final-review fix wave
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_refresh_reuse_detection_commits_even_if_redis_marking_fails(
    auth_service, mock_db
):
    user, session, token = _rotation_fixture(mock_db, revoked=True)
    _replaced_by(token, 20)
    context = MagicMock()

    with patch(
        "grpc_services.auth.mark_session_revoked",
        side_effect=RuntimeError("redis down"),
    ):
        await auth_service.Refresh(
            auth_pb2.RefreshRequest(refresh_token="old_token"), context
        )

    context.set_code.assert_called_with(grpc.StatusCode.UNAUTHENTICATED)
    assert session.revoked_at is not None
    assert session.revoke_reason == "reuse_detected"
    logs = _added(mock_db, AuditLog)
    assert [log.action for log in logs] == ["session.reuse_detected"]
    assert logs[0].target_id == str(session.id)
    mock_db.query.return_value.filter.return_value.update.assert_called_once_with(
        {RefreshToken.revoked: True}, synchronize_session=False
    )
    mock_db.commit.assert_called_once()


@pytest.mark.asyncio
async def test_refresh_rejects_pre_revoked_legacy_token_without_side_effects(
    auth_service, mock_db
):
    _rotation_fixture(mock_db, revoked=True, legacy=True)
    context = MagicMock()

    with patch("grpc_services.auth.mark_session_revoked") as mock_mark:
        response = await auth_service.Refresh(
            auth_pb2.RefreshRequest(refresh_token="old_token"), context
        )

    assert response.access_token == ""
    context.set_code.assert_called_with(grpc.StatusCode.UNAUTHENTICATED)
    mock_db.add.assert_not_called()  # no junk session, no false theft audit
    mock_mark.assert_not_called()
    mock_db.commit.assert_not_called()


@pytest.mark.asyncio
async def test_reset_password_revokes_every_session(auth_service, reset_db):
    auth_service._session_factory = reset_db
    user_id = _seed_reset(reset_db)
    with reset_db() as db:
        session = UserSession(id=uuid.uuid4(), user_id=user_id)
        db.add(session)
        db.flush()
        db.add(
            RefreshToken(
                user_id=user_id,
                session_id=session.id,
                token_hash=hashlib.sha256("session-refresh".encode()).hexdigest(),
                expires_at=datetime.now(timezone.utc) + timedelta(days=1),
                revoked=False,
            )
        )
        db.commit()
        session_id = session.id

    with patch("grpc_services.auth.mark_session_revoked") as mock_mark:
        response = await auth_service.ResetPassword(
            auth_pb2.ResetPasswordRequest(
                token="reset-tok", new_password="NewPassw0rd!"
            ),
            MagicMock(),
        )
    assert response.success is True
    mock_mark.assert_called_once_with(str(session_id))

    with reset_db() as db:
        stored = db.get(UserSession, session_id)
        assert stored.revoked_at is not None
        assert stored.revoke_reason == "password_reset"
        assert all(t.revoked for t in db.query(RefreshToken).all())

    # The other device's next refresh is a clean rejection, not a theft alert.
    result, code = auth_service._refresh_db_sync("session-refresh")
    assert result is None and code.name == "INVALID_TOKEN"
    with reset_db() as db:
        actions = [a.action for a in db.query(AuditLog).all()]
    assert "session.reuse_detected" not in actions


def test_list_sessions_hides_sessions_past_refresh_lifetime(auth_service, reset_db):
    from grpc_services.auth import REFRESH_TOKEN_TTL

    auth_service._session_factory = reset_db
    user_id = _seed_reset(reset_db)
    now = datetime.now(timezone.utc)
    with reset_db() as db:
        fresh = UserSession(id=uuid.uuid4(), user_id=user_id, created_at=now)
        stale = UserSession(
            id=uuid.uuid4(),
            user_id=user_id,
            created_at=now - REFRESH_TOKEN_TTL - timedelta(hours=1),
        )
        db.add_all([fresh, stale])
        db.commit()
        fresh_id, stale_id = str(fresh.id), str(stale.id)

    rows = auth_service._list_sessions_db_sync(user_id, fresh_id)

    ids = [r["id"] for r in rows]
    assert fresh_id in ids
    assert stale_id not in ids


@pytest.mark.asyncio
async def test_login_bounds_client_controlled_metadata(auth_service, reset_db):
    auth_service._session_factory = reset_db
    user_id = _seed_reset(reset_db)
    with reset_db() as db:
        user = db.get(User, user_id)
        db.add(
            WorkspaceMembership(
                user_id=user_id, workspace_id=user.workspace_id, role=UserRole.owner
            )
        )
        db.commit()
    context = MagicMock()
    context.invocation_metadata.return_value = (
        ("client-ip", "203.0.113.5, 10.0.0.1, " + "9" * 60),  # raw XFF chain
        ("client-user-agent", "Mozilla/5.0 " + "x" * 2000),
    )

    response = await auth_service.Login(
        auth_pb2.LoginRequest(email="jane@example.com", password="old-password"),
        context,
    )

    assert response.access_token != ""
    with reset_db() as db:
        session = db.query(UserSession).filter_by(user_id=user_id).one()
        assert len(session.user_agent_raw) == 500
        assert session.user_agent_raw.startswith("Mozilla/5.0 ")
        assert session.ip_address is None
        audit = db.query(AuditLog).filter_by(action="login.success").one()
        assert audit.ip_address is None


@pytest.mark.asyncio
async def test_login_keeps_valid_ip_and_bounds_failed_login_audit(
    auth_service, mock_db
):
    from grpc_services.auth import _sanitize_ip

    assert _sanitize_ip(" 2001:db8::1 ") == "2001:db8::1"
    assert _sanitize_ip("203.0.113.5") == "203.0.113.5"
    assert _sanitize_ip("not-an-ip") is None

    mock_db.query.return_value.filter.return_value.first.return_value = None
    context = MagicMock()
    context.invocation_metadata.return_value = (("client-ip", "203.0.113.5"),)
    await auth_service.Login(
        auth_pb2.LoginRequest(email="a" * 300 + "@example.com", password="x"),
        context,
    )
    log = _added(mock_db, AuditLog)[0]
    assert log.action == "login.failed"
    assert len(log.target_id) == 100
    assert log.ip_address == "203.0.113.5"


@pytest.mark.asyncio
async def test_register_backfills_pending_invitations():
    from sqlalchemy import create_engine, select
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from models import Base, WorkspaceInvitation
    from models.notification import Notification

    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(engine, expire_on_commit=False)
    now = datetime.now(timezone.utc)
    with factory() as db:
        owner = User(email="owner@example.com", password_hash="h", role=UserRole.owner)
        db.add(owner)
        db.flush()
        company = Workspace(name="Team", owner_id=owner.id, visibility="shared")
        db.add(company)
        db.flush()

        def inv(token, **kw):
            base = dict(
                workspace_id=company.id,
                email="new@example.com",
                role=UserRole.viewer,
                token_hash=token,
                expires_at=now + timedelta(hours=1),
                invited_by=owner.id,
            )
            base.update(kw)
            row = WorkspaceInvitation(**base)
            db.add(row)
            return row

        pending = inv("t1")
        inv("t2", declined_at=now)
        inv("t3", consumed_at=now)
        inv("t4", expires_at=now - timedelta(hours=1))
        inv("t5", email="other@example.com")
        db.commit()
        pending_id = str(pending.id)

    service = AuthService()
    service._session_factory = factory
    _, error = service._register_db_sync(
        auth_pb2.RegisterRequest(
            name="New", email="New@Example.com", password="correct horse battery"
        )
    )
    assert error.name == "SUCCESS"
    with factory() as db:
        new_user = db.scalars(select(User).where(User.email == "new@example.com")).one()
        rows = db.scalars(select(Notification)).all()
        assert len(rows) == 1
        assert rows[0].user_id == new_user.id
        assert rows[0].type == "invitation_received"
        assert rows[0].workspace_id is not None
        assert rows[0].payload == {
            "invitation_id": pending_id,
            "workspace_name": "Team",
            "role": "viewer",
            "invited_by_email": "owner@example.com",
        }
    engine.dispose()


# ---------------------------------------------------------------------------
# GetMe / totp_enabled
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_get_me_reports_totp_enabled_state(auth_service, mock_db):
    enabled_user = _active_user()
    enabled_user.totp_enabled_at = datetime.now(timezone.utc)
    disabled_user = _active_user()
    assert disabled_user.totp_enabled_at is None
    mock_db.scalar.return_value = 0

    with patch("grpc_services.utils.get_identity") as mock_get_id:
        mock_get_id.return_value = _identity(enabled_user.id)
        mock_db.query.return_value.options.return_value.filter.return_value.first.return_value = enabled_user
        mock_db.get.return_value = enabled_user.workspace
        enabled_response = await auth_service.GetMe(
            auth_pb2.GetMeRequest(), MagicMock()
        )

        mock_get_id.return_value = _identity(disabled_user.id)
        mock_db.query.return_value.options.return_value.filter.return_value.first.return_value = disabled_user
        mock_db.get.return_value = disabled_user.workspace
        disabled_response = await auth_service.GetMe(
            auth_pb2.GetMeRequest(), MagicMock()
        )

    assert enabled_response.totp_enabled is True
    assert disabled_response.totp_enabled is False
