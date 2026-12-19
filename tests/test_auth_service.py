import asyncio
import time
import pytest
from unittest.mock import MagicMock, patch
import grpc
from datetime import datetime, timedelta, timezone
import hashlib
import uuid

from grpc_services.auth import AuthService
import aegis.v2.auth_pb2 as auth_pb2
import models.agent  # noqa: F401 - registers SQLAlchemy relationship targets.
from models.workspace import Workspace
from models.onboarding_invitation import OnboardingInvitation
from models.user import User, UserActivationStatus, UserRole
from models.refresh_token import RefreshToken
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
    return db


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
    mock_db.add.assert_called_once()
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
