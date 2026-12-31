import enum
import unicodedata
import hashlib
import ipaddress
import json
import threading
import logging
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import asyncio
import grpc
import jwt
import pyotp
from sqlalchemy import and_, delete, event, func, or_
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

import aegis.v2.auth_pb2 as auth_pb2
import aegis.v2.auth_pb2_grpc as auth_pb2_grpc
from config.config import JWT_SECRET, PASSWORD_RESET_TTL_HOURS
from config.db import get_session_factory
from sqlalchemy.orm import joinedload
from models.onboarding_invitation import OnboardingInvitation
from models.workspace import Workspace
from models.token_ledger import TokenLedger
from models.refresh_token import RefreshToken
from models.user_session import UserSession
from models.audit_log import AuditLog
from models.password_reset_token import PasswordResetToken
from models.user import User, UserActivationStatus, UserRole
from models.workspace_membership import WorkspaceMembership
from models.workspace_invitation import WorkspaceInvitation
from services.notifications import invitation_received_payload, notify_users
from utils.auth_utils import verify_password, hash_password
from utils.totp_crypto import encrypt_secret
from utils.totp_verify import verify_and_consume_totp_code
from models.recovery_code import RecoveryCode
from services import (
    passkey_rate_limit,
    recovery_codes,
    webauthn_challenges,
    webauthn_service,
)
from models.trusted_device import TrustedDevice
from models.webauthn_credential import WebauthnCredential
from models.security_recovery_request import SecurityRecoveryRequest
from services import owner_reset_rate_limit, recovery_rate_limit
from services.security_management import is_security_managed_by, security_managed_ids
from services.totp_rate_limit import is_totp_locked, register_totp_failure
from utils.token_utils import (
    AGENT_TOKEN_TTL_MINUTES,
    generate_agent_token,
    generate_opaque_token,
    hash_token,
)
from utils.email_utils import (
    build_security_recovery_url,
    send_password_reset_email,
    send_security_alert_email,
    send_security_recovery_completed_email,
    send_security_recovery_requested_email,
    send_security_reset_email,
)
from utils.device_utils import parse_user_agent
from utils.geoip_utils import lookup_geoip
from services.session_revocation import mark_session_revoked
from services.email_service import EmailService, create_email_service
from grpc_services.utils import with_identity

logger = logging.getLogger(__name__)

# Rotation keeps the original expires_at, so this is also the session lifetime.
REFRESH_TOKEN_TTL = timedelta(days=7)

# Account-security actions shown to the user; admin actions (scans, members) are not.
ACTIVITY_ACTION_PREFIXES = (
    "login.",
    "totp.",
    "passkey.",
    "password.",
    "security.",
    "session.",
)
ACTIVITY_DEFAULT_LIMIT = 20
ALERT_MAX_PENDING = 50
TRUSTED_DEVICE_MAX = 20  # per user; the oldest last_seen_at is evicted
DEVICE_TOKEN_MAX_LEN = 200  # longer client values are treated as unknown
ACTIVITY_MAX_LIMIT = 50
USER_AGENT_MAX_LEN = 500  # UserSession.user_agent_raw is String(500)
AUDIT_TARGET_ID_MAX_LEN = 100  # AuditLog.target_id is String(100)
PASSKEY_NAME_MAX_LEN = 100  # WebauthnCredential.name is String(100)
CREDENTIAL_ID_MAX_LEN = 512  # WebauthnCredential.credential_id is String(512)


def _is_totp_code_format(value: str) -> bool:
    """True for a 6-digit ASCII numeric string (a TOTP code, never a recovery code)."""
    return len(value) == 6 and value.isascii() and value.isdigit()


def _utc(value: datetime) -> datetime:
    """SQLite hands back naive datetimes; the app only ever stores UTC."""
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value


def _sanitize_ip(value: str | None) -> str | None:
    """Keep only a single, valid IP (fits String(45)); drop anything else."""
    if not value:
        return None
    try:
        ip = str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None
    return ip if len(ip) <= 45 else None  # e.g. IPv6 with a long scope id


class AuthErrorCode(enum.Enum):
    """Structured error codes for Auth synchronization methods."""

    SUCCESS = 0
    INVALID_CREDENTIALS = 1
    USER_INACTIVE = 2
    DB_ERROR = 3
    INVALID_TOKEN = 4
    USER_NOT_FOUND = 5
    EMAIL_EXISTS = 6
    INVALID_INPUT = 7
    FORBIDDEN = 8
    REQUIRES_TOTP = 9
    RATE_LIMITED = 10
    UNAVAILABLE = 11
    NOT_FOUND = 12
    ALREADY_EXISTS = 13


class AuthService(auth_pb2_grpc.AuthServiceServicer):
    """AuthService handles user login, token refresh, and logout."""

    def __init__(self, email_service: EmailService | None = None):
        self._session_factory = None
        self.email_service = email_service or create_email_service()
        self._background_tasks: set[asyncio.Task] = set()
        # Security-alert emails go through this pool: DB threads never block on
        # the mail provider, and a failing provider can never affect an RPC.
        self._alert_executor = ThreadPoolExecutor(
            max_workers=2, thread_name_prefix="security-alert"
        )
        # Bounds the pending alerts; overflow is dropped (best effort).
        self._alert_slots = threading.BoundedSemaphore(ALERT_MAX_PENDING)

    @property
    def session_factory(self):
        """Lazy-loaded session factory to avoid startup failure."""
        if self._session_factory is None:
            self._session_factory = get_session_factory()
        return self._session_factory

    def _generate_access_token(
        self, user: User, membership=None, session_id: str | None = None
    ) -> str:
        """Generates a JWT Access Token valid for 15 minutes."""
        payload = {
            "sub": str(user.id),
            "workspace_id": str(membership.workspace_id)
            if membership
            else (str(user.workspace_id) if user.workspace_id else None),
            "email": user.email,
            "role": membership.role if membership else user.role,
            "iat": datetime.now(timezone.utc),
            "exp": datetime.now(timezone.utc) + timedelta(minutes=15),
            "session_id": session_id,
        }
        return jwt.encode(payload, JWT_SECRET, algorithm="HS256")

    def _hash_token(self, token: str) -> str:
        """Helper to hash refresh tokens consistently."""
        return hashlib.sha256(token.encode()).hexdigest()

    def _active_membership(self, db, user):
        memberships = (
            db.query(WorkspaceMembership)
            .filter(WorkspaceMembership.user_id == user.id)
            .all()
        )
        if not memberships:
            return None
        selected = next(
            (m for m in memberships if m.workspace_id == user.workspace_id), None
        )
        if selected:
            return selected
        selected = next(
            (
                m
                for m in memberships
                if m.workspace.visibility == "private"
                and m.workspace.owner_id == user.id
            ),
            None,
        )
        selected = selected or next(iter(memberships), None)
        if selected:
            user.workspace_id = selected.workspace_id
        return selected

    def _access_token_for_user(self, db, user, session_id: str | None = None):
        membership = self._active_membership(db, user)
        if user.workspace_id and membership is None:
            return None
        return self._generate_access_token(user, membership, session_id=session_id)

    def _extract_client_metadata(self, context) -> tuple[str | None, str | None]:
        """Reads the client IP / User-Agent forwarded by the Gateway as gRPC metadata."""
        metadata = dict(context.invocation_metadata() or ())
        return metadata.get("client-ip"), metadata.get("client-user-agent")

    def _send_security_alert(
        self, *, to: str, user_name: str, title: str, lines: list[str]
    ) -> None:
        """Send one alert email; swallows and logs (class name only) any error."""
        try:
            send_security_alert_email(
                to=to,
                user_name=user_name,
                title=title,
                lines=lines,
                email_service=self.email_service,
            )
        except Exception as exc:
            logger.error("Security alert email failed: %s", type(exc).__name__)

    def _queue_alert(
        self, *, to: str, user_name: str, title: str, lines: list[str]
    ) -> None:
        """Fire-and-forget alert. Call only AFTER the action is committed."""
        if not self._alert_slots.acquire(blocking=False):
            logger.error("Security alert dropped: queue full")
            return

        def job():
            try:
                self._send_security_alert(
                    to=to, user_name=user_name, title=title, lines=lines
                )
            finally:
                self._alert_slots.release()

        try:
            self._alert_executor.submit(job)
        except Exception as exc:
            self._alert_slots.release()
            logger.error("Security alert not queued: %s", type(exc).__name__)

    @staticmethod
    def _resolve_trusted_device(
        db, user_id, device_token: str | None
    ) -> tuple[bool, str]:
        """Returns (is_new_device, token_to_return). Never logs the token.

        Only a token stored for THIS user is known (it then gets last_seen_at
        refreshed and is returned as is). Anything else is a new device: a fresh
        token is stored (hash only), keeping at most TRUSTED_DEVICE_MAX per user.
        The first-ever session of an account is a new device but never alerts
        (decided by the caller). Must run BEFORE the new session row is added.
        """
        now = datetime.now(timezone.utc)
        if device_token and len(device_token) > DEVICE_TOKEN_MAX_LEN:
            device_token = None
        try:
            # A failure here must never break the login: roll back to the
            # savepoint, treat the device as new and issue no token.
            with db.begin_nested():
                if device_token:
                    known = (
                        db.query(TrustedDevice)
                        .filter(
                            TrustedDevice.user_id == user_id,
                            TrustedDevice.token_hash == hash_token(device_token),
                        )
                        .first()
                    )
                    if known is not None:
                        known.last_seen_at = now
                        db.flush()
                        return False, device_token
                raw = generate_opaque_token("aegis_dev_")
                db.add(
                    TrustedDevice(
                        user_id=user_id,
                        token_hash=hash_token(raw),
                        created_at=now,
                        last_seen_at=now,
                    )
                )
                db.flush()
                overflow = (
                    db.query(TrustedDevice.id)
                    .filter(TrustedDevice.user_id == user_id)
                    .order_by(
                        TrustedDevice.last_seen_at.desc(),
                        TrustedDevice.created_at.desc(),
                        TrustedDevice.id.desc(),
                    )
                    .offset(TRUSTED_DEVICE_MAX)
                    .all()
                )
                if overflow:
                    db.execute(
                        delete(TrustedDevice).where(
                            TrustedDevice.id.in_([row.id for row in overflow])
                        )
                    )
            return True, raw
        except SQLAlchemyError as exc:
            logger.error("Trusted device update failed: %s", type(exc).__name__)
            return True, ""

    def _create_session_tokens(
        self,
        db,
        user: User,
        ip_address: str | None = None,
        user_agent: str | None = None,
        device_token: str | None = None,
        track_device: bool = True,
    ) -> tuple[str, str, str]:
        """Opens a session; returns (access_token, refresh_token, device_token)."""
        # Client-controlled values: bound them to the column sizes.
        ip_address = _sanitize_ip(ip_address)
        user_agent = user_agent[:USER_AGENT_MAX_LEN] if user_agent else None
        session_id = uuid.uuid4()
        access_token = self._access_token_for_user(db, user, session_id=str(session_id))
        if access_token is None:
            raise ValueError("No accessible workspace")
        device = parse_user_agent(user_agent)
        geo = lookup_geoip(ip_address)
        # First-ever login = no earlier login audit entry. Signup/setup sessions
        # write none, and a wipe (recovery/reset) or the rollout leaves earlier
        # entries, so those cases still alert. Must run BEFORE this login's
        # own audit row is added.
        is_new_device, alert_wanted = False, False
        if track_device:
            has_logged_in = (
                db.query(AuditLog.id)
                .filter(
                    AuditLog.user_id == user.id,
                    AuditLog.action.in_(("login.success", "login.passkey_success")),
                )
                .first()
                is not None
            )
            is_new_device, device_token = self._resolve_trusted_device(
                db, user.id, device_token
            )
            alert_wanted = is_new_device and has_logged_in
        else:
            device_token = ""
        if alert_wanted:
            when = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
            alert = {
                "to": user.email,
                "user_name": user.name or "",
                "title": "Nouvelle connexion",
                "lines": [
                    "Une connexion à votre compte vient d'être effectuée depuis "
                    "un nouvel appareil.",
                    f"Navigateur : {device['browser'] or 'Inconnu'}",
                    f"Système : {device['os'] or 'Inconnu'}",
                    f"Adresse IP : {ip_address or 'Inconnue'}",
                    f"Date : {when}",
                ],
            }
            # Fires only once the login transaction is really committed.
            event.listen(
                db,
                "after_commit",
                lambda _session: self._queue_alert(**alert),
                once=True,
            )
        session = UserSession(
            id=session_id,
            user_id=user.id,
            device_name=device["device_name"],
            browser=device["browser"],
            os=device["os"],
            ip_address=ip_address,
            country=geo["country"],
            city=geo["city"],
            user_agent_raw=user_agent,
        )
        db.add(session)
        db.flush()
        raw_refresh_token = str(uuid.uuid4())
        db.add(
            RefreshToken(
                user_id=user.id,
                session_id=session.id,
                token_hash=self._hash_token(raw_refresh_token),
                expires_at=datetime.now(timezone.utc) + REFRESH_TOKEN_TTL,
            )
        )
        return access_token, raw_refresh_token, device_token

    @staticmethod
    def _notify_pending_invitations(db, user):
        """Show invitations sent before sign-up in the new user's bell."""
        now = datetime.now(timezone.utc)
        pending = (
            db.query(WorkspaceInvitation)
            .filter(
                WorkspaceInvitation.email == user.email,
                WorkspaceInvitation.consumed_at.is_(None),
                WorkspaceInvitation.declined_at.is_(None),
                WorkspaceInvitation.expires_at > now,
            )
            .all()
        )
        for invitation in pending:
            workspace = db.get(Workspace, invitation.workspace_id)
            inviter = db.get(User, invitation.invited_by)
            if workspace is None or inviter is None:
                continue
            notify_users(
                db,
                [user.id],
                "invitation_received",
                invitation_received_payload(invitation, workspace.name, inviter.email),
                workspace.id,
            )

    def _register_db_sync(
        self,
        request: auth_pb2.RegisterRequest,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ):
        name = request.name.strip()
        email = request.email.strip().lower()
        if (
            not name
            or len(name) > 255
            or len(email) > 255
            or email.count("@") != 1
            or not email.split("@")[0]
            or "." not in email.split("@")[1]
            or any(char.isspace() for char in email)
            or not 12 <= len(request.password.encode("utf-8")) <= 72
        ):
            return None, AuthErrorCode.INVALID_INPUT

        with self.session_factory() as db:
            try:
                user = User(
                    id=uuid.uuid4(),
                    name=name,
                    email=email,
                    password_hash=hash_password(request.password),
                    role=UserRole.owner,
                    is_active=True,
                    activation_status=UserActivationStatus.active,
                )
                db.add(user)
                db.flush()
                workspace = Workspace(
                    id=uuid.uuid4(),
                    name=f"Espace de {name}",
                    visibility="private",
                    owner_id=user.id,
                    token_balance=100,
                )
                db.add(workspace)
                db.flush()
                user.workspace_id = workspace.id
                db.add(
                    WorkspaceMembership(
                        user_id=user.id, workspace_id=workspace.id, role=UserRole.owner
                    )
                )
                db.add(
                    TokenLedger(workspace_id=workspace.id, amount=100, reason="welcome")
                )
                db.flush()
                self._notify_pending_invitations(db, user)
                access_token, refresh_token, _ = self._create_session_tokens(
                    db, user, ip_address, user_agent, track_device=False
                )
                db.commit()
                return (access_token, refresh_token), AuthErrorCode.SUCCESS
            except IntegrityError as exc:
                db.rollback()
                if "users.email" in str(exc.orig) or "users_email_key" in str(exc.orig):
                    return None, AuthErrorCode.EMAIL_EXISTS
                logger.exception("Database integrity error during registration")
                return None, AuthErrorCode.DB_ERROR
            except Exception:
                db.rollback()
                logger.exception("Database error during registration")
                return None, AuthErrorCode.DB_ERROR

    async def Register(
        self, request: auth_pb2.RegisterRequest, context
    ) -> auth_pb2.RegisterResponse:
        ip_address, user_agent = self._extract_client_metadata(context)
        try:
            result, code = await asyncio.to_thread(
                self._register_db_sync, request, ip_address, user_agent
            )
        except Exception:
            logger.exception("Unexpected error in Register RPC")
            context.set_code(grpc.StatusCode.INTERNAL)
            context.set_details("Internal service error")
            return auth_pb2.RegisterResponse()
        if code != AuthErrorCode.SUCCESS:
            status = {
                AuthErrorCode.INVALID_INPUT: grpc.StatusCode.INVALID_ARGUMENT,
                AuthErrorCode.EMAIL_EXISTS: grpc.StatusCode.ALREADY_EXISTS,
            }.get(code, grpc.StatusCode.INTERNAL)
            context.set_code(status)
            context.set_details(
                {
                    AuthErrorCode.INVALID_INPUT: "Invalid registration details",
                    AuthErrorCode.EMAIL_EXISTS: "Email already registered",
                }.get(code, "Internal registration error")
            )
            return auth_pb2.RegisterResponse()
        return auth_pb2.RegisterResponse(
            access_token=result[0], refresh_token=result[1]
        )

    @staticmethod
    def _account_check(user: User) -> AuthErrorCode | None:
        """Account-state checks shared by every login path (password and passkey).
        Returns the error to report, or None when the account may log in."""
        if not user.is_active:
            return AuthErrorCode.USER_INACTIVE
        return None

    def _login_db_sync(
        self,
        request: auth_pb2.LoginRequest,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ):
        """Synchronous part of Login logic."""
        ip_address = _sanitize_ip(ip_address)
        with self.session_factory() as db:
            user = db.query(User).filter(User.email == request.email).first()
            if not user or not verify_password(request.password, user.password_hash):
                try:
                    db.add(
                        AuditLog(
                            user_id=user.id if user else None,
                            workspace_id=None,
                            action="login.failed",
                            target_type="user",
                            target_id=request.email[:AUDIT_TARGET_ID_MAX_LEN],
                            ip_address=ip_address,
                        )
                    )
                    db.commit()
                except Exception:
                    db.rollback()
                    logger.exception("Failed to write login.failed audit log")
                return None, AuthErrorCode.INVALID_CREDENTIALS

            account_error = self._account_check(user)
            if account_error is not None:
                return None, account_error

            methods = []
            if user.totp_enabled_at is not None:
                methods.append("totp")
            if self._passkey_count(db, user.id) > 0:
                methods.append("passkey")
            if methods:
                mfa_token = jwt.encode(
                    {
                        "sub": str(user.id),
                        "typ": "mfa_challenge",
                        "jti": str(uuid.uuid4()),
                        "exp": datetime.now(timezone.utc) + timedelta(minutes=2),
                    },
                    JWT_SECRET,
                    algorithm="HS256",
                )
                return (mfa_token, methods), AuthErrorCode.REQUIRES_TOTP

            try:
                (
                    access_token,
                    raw_refresh_token,
                    device_token,
                ) = self._create_session_tokens(
                    db, user, ip_address, user_agent, request.device_token
                )
                db.add(
                    AuditLog(
                        user_id=user.id,
                        workspace_id=user.workspace_id,
                        action="login.success",
                        target_type="user",
                        target_id=str(user.id),
                        ip_address=ip_address,
                    )
                )
                db.commit()
            except Exception:
                db.rollback()
                logger.exception(f"Database error during login for user ID: {user.id}")
                return None, AuthErrorCode.DB_ERROR

            return (
                access_token,
                raw_refresh_token,
                device_token,
            ), AuthErrorCode.SUCCESS

    def _switch_workspace_db_sync(
        self, user_id: str, workspace_id: str, session_id: str | None
    ):
        try:
            user_uuid = uuid.UUID(user_id)
            workspace_uuid = uuid.UUID(workspace_id)
        except ValueError:
            return None, AuthErrorCode.INVALID_INPUT
        # The new token must stay bound to the caller's session, otherwise it
        # escapes revocation. Sessionless (pre-session) tokens must refresh first.
        try:
            session_uuid = uuid.UUID(str(session_id)) if session_id else None
        except ValueError:
            session_uuid = None
        if session_uuid is None:
            return None, AuthErrorCode.FORBIDDEN
        with self.session_factory() as db:
            user = db.get(User, user_uuid)
            if not user or not user.is_active:
                return None, AuthErrorCode.FORBIDDEN
            session = db.get(UserSession, session_uuid)
            if (
                session is None
                or session.user_id != user_uuid
                or session.revoked_at is not None
            ):
                return None, AuthErrorCode.FORBIDDEN
            membership = db.get(WorkspaceMembership, (user_uuid, workspace_uuid))
            if not membership:
                return None, AuthErrorCode.FORBIDDEN
            user.workspace_id = membership.workspace_id
            token = self._generate_access_token(
                user, membership, session_id=str(session.id)
            )
            db.commit()
            return token, AuthErrorCode.SUCCESS

    @with_identity(verified_only=True)
    async def SwitchWorkspace(self, request, context, identity):
        token, code = await asyncio.to_thread(
            self._switch_workspace_db_sync,
            identity["user_id"],
            request.workspace_id,
            identity.get("session_id"),
        )
        if code != AuthErrorCode.SUCCESS:
            context.set_code(
                grpc.StatusCode.INVALID_ARGUMENT
                if code == AuthErrorCode.INVALID_INPUT
                else grpc.StatusCode.PERMISSION_DENIED
            )
            return auth_pb2.SwitchWorkspaceResponse()
        return auth_pb2.SwitchWorkspaceResponse(access_token=token)

    def _setup_password_db_sync(
        self,
        invitation_token: str,
        new_password: str,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ):
        with self.session_factory() as db:
            invitation = (
                db.query(OnboardingInvitation)
                .options(
                    joinedload(OnboardingInvitation.user).joinedload(User.workspace)
                )
                .filter(OnboardingInvitation.token_hash == hash_token(invitation_token))
                .first()
            )

            if not invitation or invitation.is_used or invitation.is_expired:
                return None, AuthErrorCode.INVALID_TOKEN

            user = invitation.user
            if not user:
                return None, AuthErrorCode.USER_NOT_FOUND
            if not user.workspace:
                return None, AuthErrorCode.USER_NOT_FOUND

            if (
                user.activation_status != UserActivationStatus.pending_activation
                or user.is_active
            ):
                return None, AuthErrorCode.INVALID_TOKEN

            try:
                agent_token = ""
                agent_token_expires_at = None
                user.password_hash = hash_password(new_password)
                user.is_active = True
                user.activation_status = UserActivationStatus.active
                if user.role == UserRole.owner:
                    agent_token = generate_agent_token()
                    agent_token_expires_at = datetime.now(timezone.utc) + timedelta(
                        minutes=AGENT_TOKEN_TTL_MINUTES
                    )
                    user.workspace.deployment_token = hash_token(agent_token)
                    user.workspace.deployment_token_expires_at = agent_token_expires_at
                invitation.used_at = datetime.now(timezone.utc)
                access_token, refresh_token, _ = self._create_session_tokens(
                    db, user, ip_address, user_agent, track_device=False
                )
                db.commit()
                return (
                    access_token,
                    refresh_token,
                    agent_token,
                    agent_token_expires_at,
                ), AuthErrorCode.SUCCESS
            except Exception:
                db.rollback()
                logger.exception(
                    "Database error during setup-password for user ID: %s", user.id
                )
                return None, AuthErrorCode.DB_ERROR

    def _forgot_password_db_sync(self, email: str) -> tuple[str, str, str, str] | None:
        """DB work for ForgotPassword; returns email data, or None if no email."""
        with self.session_factory() as db:
            user = (
                db.query(User)
                .options(joinedload(User.workspace))
                .filter(func.lower(User.email) == email.strip().lower())
                .first()
            )
            if (
                not user
                or not user.is_active
                or user.activation_status != UserActivationStatus.active
            ):
                return None

            try:
                now = datetime.now(timezone.utc)
                prior_tokens = (
                    db.query(PasswordResetToken)
                    .filter(
                        PasswordResetToken.user_id == user.id,
                        PasswordResetToken.used_at.is_(None),
                    )
                    .all()
                )
                for prior in prior_tokens:
                    prior.used_at = now

                token = generate_opaque_token()
                db.add(
                    PasswordResetToken(
                        user_id=user.id,
                        token_hash=hash_token(token),
                        expires_at=now + timedelta(hours=PASSWORD_RESET_TTL_HOURS),
                    )
                )
                workspace_name = user.workspace.name if user.workspace else ""
                user_email, user_name = user.email, user.name or ""
                db.commit()
                return user_email, user_name, workspace_name, token
            except Exception:
                db.rollback()
                logger.exception("Database error during forgot-password")
                return None

    async def ForgotPassword(
        self, request: auth_pb2.ForgotPasswordRequest, context
    ) -> auth_pb2.ForgotPasswordResponse:
        """Always succeeds identically; never reveals whether the email exists.

        All DB and email work runs in a fire-and-forget background task, so the
        response path does no I/O and its timing cannot reveal whether an
        account exists.
        """
        task = asyncio.create_task(self._forgot_password_background(request.email))
        # Keep a strong ref so the task isn't garbage-collected mid-flight.
        self._background_tasks.add(task)
        task.add_done_callback(self._on_email_task_done)
        return auth_pb2.ForgotPasswordResponse()

    async def _forgot_password_background(self, email: str) -> None:
        """All DB and email-provider work for ForgotPassword, off the response path."""
        try:
            email_data = await asyncio.to_thread(self._forgot_password_db_sync, email)
            if email_data is not None:
                user_email, user_name, workspace_name, token = email_data
                await asyncio.to_thread(
                    send_password_reset_email,
                    user_email=user_email,
                    user_name=user_name,
                    workspace_name=workspace_name,
                    reset_token=token,
                    email_service=self.email_service,
                )
        except Exception:
            logger.exception("ForgotPassword background task failed")

    def _reset_password_db_sync(self, token: str, new_password: str) -> AuthErrorCode:
        with self.session_factory() as db:
            reset_token = (
                db.query(PasswordResetToken)
                .options(joinedload(PasswordResetToken.user))
                .filter(PasswordResetToken.token_hash == hash_token(token))
                .first()
            )
            if not reset_token or reset_token.is_used or reset_token.is_expired:
                return AuthErrorCode.INVALID_TOKEN

            # Re-check at consumption time; same code so account state never leaks.
            user = reset_token.user
            if (
                not user
                or not user.is_active
                or user.activation_status != UserActivationStatus.active
            ):
                return AuthErrorCode.INVALID_TOKEN

            try:
                user.password_hash = hash_password(new_password)
                reset_token.used_at = datetime.now(timezone.utc)
                to, name = user.email, user.name or ""
                db.add(
                    AuditLog(
                        user_id=user.id,
                        workspace_id=user.workspace_id,
                        action="password.reset_by_email",
                        target_type="user",
                        target_id=str(user.id),
                    )
                )
                # A stolen-password session must not survive a reset: kill every
                # session (DB + Redis), so access tokens die now and other devices
                # get a clean INVALID_TOKEN instead of a false reuse alert.
                db.execute(
                    delete(TrustedDevice).where(TrustedDevice.user_id == user.id)
                )
                self._revoke_sessions_sync(db, user.id, None, "password_reset")
                # Legacy refresh tokens predating sessions have no session to kill.
                db.query(RefreshToken).filter(
                    RefreshToken.user_id == user.id,
                    RefreshToken.session_id.is_(None),
                    RefreshToken.revoked == False,  # noqa: E712
                ).update({"revoked": True}, synchronize_session=False)
                db.commit()
            except Exception:
                db.rollback()
                logger.exception("Database error during reset-password")
                return AuthErrorCode.DB_ERROR
            self._queue_alert(
                to=to,
                user_name=name,
                title="Mot de passe modifié",
                lines=[
                    "Votre mot de passe vient d'être réinitialisé à l'aide du "
                    "lien reçu par email."
                ],
            )
            return AuthErrorCode.SUCCESS

    async def ResetPassword(
        self, request: auth_pb2.ResetPasswordRequest, context
    ) -> auth_pb2.ResetPasswordResponse:
        """Consumes a one-time reset token, sets the password, revokes sessions."""
        try:
            code = await asyncio.to_thread(
                self._reset_password_db_sync, request.token, request.new_password
            )
        except Exception:
            logger.exception("Unexpected error in ResetPassword RPC")
            context.set_code(grpc.StatusCode.INTERNAL)
            context.set_details("Internal service error")
            return auth_pb2.ResetPasswordResponse(success=False)

        if code == AuthErrorCode.SUCCESS:
            return auth_pb2.ResetPasswordResponse(success=True)
        if code == AuthErrorCode.INVALID_TOKEN:
            context.set_code(grpc.StatusCode.UNAUTHENTICATED)
            context.set_details("Invalid or expired reset token")
        else:
            context.set_code(grpc.StatusCode.INTERNAL)
            context.set_details("Internal service error")
        return auth_pb2.ResetPasswordResponse(success=False)

    def _on_email_task_done(self, task: "asyncio.Task") -> None:
        self._background_tasks.discard(task)
        if not task.cancelled() and task.exception() is not None:
            logger.error(
                "Password reset background task failed", exc_info=task.exception()
            )

    async def SetupPassword(
        self, request: auth_pb2.SetupPasswordRequest, context
    ) -> auth_pb2.SetupPasswordResponse:
        """Activates an invited account and starts a user session."""
        ip_address, user_agent = self._extract_client_metadata(context)
        try:
            result, code = await asyncio.to_thread(
                self._setup_password_db_sync,
                request.invitation_token,
                request.new_password,
                ip_address,
                user_agent,
            )
        except Exception:
            logger.exception("Unexpected error in SetupPassword RPC")
            context.set_code(grpc.StatusCode.INTERNAL)
            context.set_details("Internal service error")
            return auth_pb2.SetupPasswordResponse()

        if code != AuthErrorCode.SUCCESS:
            if code == AuthErrorCode.INVALID_TOKEN:
                context.set_code(grpc.StatusCode.UNAUTHENTICATED)
                context.set_details("Invalid or expired invitation token")
            elif code == AuthErrorCode.USER_NOT_FOUND:
                context.set_code(grpc.StatusCode.NOT_FOUND)
                context.set_details("Invited user not found")
            else:
                context.set_code(grpc.StatusCode.INTERNAL)
                context.set_details("Internal activation error")
            return auth_pb2.SetupPasswordResponse()

        access_token, refresh_token, agent_token, agent_token_expires_at = result
        response = auth_pb2.SetupPasswordResponse(
            access_token=access_token,
            refresh_token=refresh_token,
            agent_token=agent_token,
        )
        if agent_token_expires_at is not None:
            response.expires_at.FromDatetime(agent_token_expires_at)
        return response

    async def Login(
        self, request: auth_pb2.LoginRequest, context
    ) -> auth_pb2.LoginResponse:
        """Authenticates user and returns Access + Refresh tokens."""
        ip_address, user_agent = self._extract_client_metadata(context)
        try:
            result, code = await asyncio.to_thread(
                self._login_db_sync, request, ip_address, user_agent
            )
        except Exception:
            logger.exception("Unexpected error in Login RPC")
            context.set_code(grpc.StatusCode.INTERNAL)
            context.set_details("Internal service error")
            return auth_pb2.LoginResponse()

        if code == AuthErrorCode.REQUIRES_TOTP:
            mfa_token, methods = result
            return auth_pb2.LoginResponse(
                requires_totp="totp" in methods,
                mfa_token=mfa_token,
                mfa_methods=methods,
            )

        if code != AuthErrorCode.SUCCESS:
            if code == AuthErrorCode.INVALID_CREDENTIALS:
                context.set_code(grpc.StatusCode.UNAUTHENTICATED)
                context.set_details("Invalid email or password")
            elif code == AuthErrorCode.USER_INACTIVE:
                context.set_code(grpc.StatusCode.PERMISSION_DENIED)
                context.set_details("User account is inactive")
            else:
                context.set_code(grpc.StatusCode.INTERNAL)
                context.set_details("Internal authentication error")
            return auth_pb2.LoginResponse()

        access_token, refresh_token, device_token = result
        return auth_pb2.LoginResponse(
            access_token=access_token,
            refresh_token=refresh_token,
            device_token=device_token,
        )

    def _refresh_db_sync(self, refresh_token: str):
        """Synchronous part of Refresh logic."""
        with self.session_factory() as db:
            lookup_hash = self._hash_token(refresh_token)
            token_entry = (
                db.query(RefreshToken)
                .filter(RefreshToken.token_hash == lookup_hash)
                .first()
            )

            if not token_entry or token_entry.is_expired:
                return None, AuthErrorCode.INVALID_TOKEN

            user = token_entry.user
            if user is None or not user.is_active:
                return None, AuthErrorCode.INVALID_TOKEN

            now = datetime.now(timezone.utc)

            if token_entry.session_id is None:
                if token_entry.revoked:
                    # Already-revoked legacy token: no session to kill, no theft
                    # signal worth a junk session row - just reject it.
                    return None, AuthErrorCode.INVALID_TOKEN
                # Legacy token minted before sessions existed: backfill a bare session.
                legacy_session = UserSession(id=uuid.uuid4(), user_id=user.id)
                db.add(legacy_session)
                db.flush()
                token_entry.session = legacy_session
                token_entry.session_id = legacy_session.id

            session = token_entry.session
            if session is None or session.revoked_at is not None:
                return None, AuthErrorCode.INVALID_TOKEN

            if token_entry.revoked is True:
                in_grace = False
                # Anchor to this token's own (set-once) replaced_at so the window
                # does not slide when retries mint newer successors.
                if (
                    token_entry.replaced_by is not None
                    and token_entry.replaced_at is not None
                ):
                    rotated_at = token_entry.replaced_at
                    if rotated_at.tzinfo is None:
                        rotated_at = rotated_at.replace(tzinfo=timezone.utc)
                    in_grace = now - rotated_at <= timedelta(seconds=10)
                if not in_grace:
                    # Reuse of an already-rotated token: treat as theft, kill session.
                    # Shared helper so a Redis outage cannot roll the revoke back.
                    self._revoke_one_session(
                        db,
                        session,
                        "reuse_detected",
                        audit_action="session.reuse_detected",
                        workspace_id=user.workspace_id,
                    )
                    db.commit()
                    return None, AuthErrorCode.INVALID_TOKEN

            # Normal rotation (also the grace-window retry path).
            if not token_entry.revoked:
                token_entry.revoked = True
            if token_entry.replaced_at is None:
                token_entry.replaced_at = now

            new_raw = str(uuid.uuid4())
            new_token = RefreshToken(
                id=uuid.uuid4(),
                user_id=user.id,
                token_hash=self._hash_token(new_raw),
                session_id=session.id,
                expires_at=token_entry.expires_at,
            )
            db.add(new_token)
            db.flush()
            token_entry.replaced_by_id = new_token.id

            session.last_active_at = now
            access_token = self._access_token_for_user(
                db, user, session_id=str(session.id)
            )
            if access_token is None:
                return None, AuthErrorCode.INVALID_TOKEN
            db.commit()
            return (access_token, new_raw), AuthErrorCode.SUCCESS

    async def Refresh(
        self, request: auth_pb2.RefreshRequest, context
    ) -> auth_pb2.RefreshResponse:
        """Validates refresh token and returns a new Access token."""
        try:
            result, code = await asyncio.to_thread(
                self._refresh_db_sync, request.refresh_token
            )
        except Exception:
            logger.exception("Unexpected error in Refresh RPC")
            context.set_code(grpc.StatusCode.INTERNAL)
            context.set_details("Internal service error")
            return auth_pb2.RefreshResponse()

        if code != AuthErrorCode.SUCCESS:
            context.set_code(grpc.StatusCode.UNAUTHENTICATED)
            context.set_details("Invalid or expired refresh token")
            return auth_pb2.RefreshResponse()

        access_token, new_refresh_token = result
        return auth_pb2.RefreshResponse(
            access_token=access_token, refresh_token=new_refresh_token
        )

    def _get_me_db_sync(self, user_id: str, workspace_id: str, role: str):
        """Synchronous part of GetMe logic."""
        with self.session_factory() as db:
            user = (
                db.query(User)
                .options(joinedload(User.workspace))
                .filter(User.id == uuid.UUID(user_id))
                .first()
            )
            if not user or not user.is_active:
                return None, AuthErrorCode.USER_INACTIVE
            workspace = db.get(Workspace, uuid.UUID(workspace_id))

            # Extract data while session is open to avoid DetachedInstanceError
            user_data = {
                "id": str(user.id),
                "name": user.name or "",
                "avatar_url": user.avatar_url or "",
                "email": user.email,
                "role": role,
                "workspace_id": workspace_id,
                "company_name": workspace.name if workspace else "",
                "workspace_visibility": workspace.visibility if workspace else "",
                "totp_enabled": user.totp_enabled_at is not None,
                "recovery_codes_remaining": 0,
                "recovery_codes_generated": False,
                "passkey_count": self._passkey_count(db, user.id),
                "pending_security_recovery_at": self._pending_recovery_at(db, user.id),
            }
            if user.totp_enabled_at is not None or user_data["passkey_count"] > 0:
                user_data["recovery_codes_remaining"] = recovery_codes.remaining_count(
                    db, user.id
                )
                user_data["recovery_codes_generated"] = recovery_codes.ever_generated(
                    db, user.id
                )

            return user_data, AuthErrorCode.SUCCESS

    @staticmethod
    def _pending_recovery_at(db, user_id) -> datetime | None:
        """Earliest executable_at among the user's still-usable recovery requests."""
        now = datetime.now(timezone.utc)
        rows = (
            db.query(SecurityRecoveryRequest)
            .filter(
                SecurityRecoveryRequest.user_id == user_id,
                SecurityRecoveryRequest.cancelled_at.is_(None),
                SecurityRecoveryRequest.completed_at.is_(None),
            )
            .all()
        )
        times = [_utc(r.executable_at) for r in rows if _utc(r.expires_at) > now]
        return min(times) if times else None

    @with_identity(verified_only=True)
    async def GetMe(self, request, context, identity) -> auth_pb2.GetMeResponse:
        """Retrieves the authenticated user's profile based on verified JWT identity."""
        user_id = identity["user_id"]

        try:
            user, code = await asyncio.to_thread(
                self._get_me_db_sync,
                user_id,
                identity["workspace_id"],
                identity["role"],
            )
        except Exception:
            logger.exception("Unexpected error in GetMe RPC")
            context.set_code(grpc.StatusCode.INTERNAL)
            context.set_details("Internal service error")
            return auth_pb2.GetMeResponse()

        if code != AuthErrorCode.SUCCESS:
            context.set_code(grpc.StatusCode.NOT_FOUND)
            context.set_details("User not found or inactive")
            return auth_pb2.GetMeResponse()

        response = auth_pb2.GetMeResponse(
            id=user["id"],  # Fix typo: user is now a dict
            name=user["name"],
            email=user["email"],
            role=user["role"],
            workspace_id=user["workspace_id"],
            company_name=user["company_name"],
            avatar_url=user["avatar_url"],
            workspace_visibility=user["workspace_visibility"],
            totp_enabled=user["totp_enabled"],
            recovery_codes_remaining=user["recovery_codes_remaining"],
            recovery_codes_generated=user["recovery_codes_generated"],
            passkey_count=user["passkey_count"],
        )
        if user["pending_security_recovery_at"] is not None:
            response.pending_security_recovery_at.FromDatetime(
                user["pending_security_recovery_at"]
            )
        return response

    def _logout_db_sync(self, refresh_token: str) -> AuthErrorCode:
        """Synchronous part of Logout logic."""
        with self.session_factory() as db:
            lookup_hash = self._hash_token(refresh_token)
            token_entry = (
                db.query(RefreshToken)
                .filter(RefreshToken.token_hash == lookup_hash)
                .first()
            )

            if not token_entry:
                return AuthErrorCode.SUCCESS  # Idempotent

            try:
                session = (
                    db.get(UserSession, token_entry.session_id)
                    if token_entry.session_id is not None
                    else None
                )
                if session is not None and session.revoked_at is None:
                    # Kills the session and ALL its refresh tokens.
                    self._revoke_one_session(db, session, "user_logout")
                # Legacy / already-revoked session: revoke just this token.
                token_entry.revoked = True
                db.commit()
            except Exception:
                db.rollback()
                logger.exception("Database error during logout")
                return AuthErrorCode.DB_ERROR

            return AuthErrorCode.SUCCESS

    async def Logout(
        self, request: auth_pb2.LogoutRequest, context
    ) -> auth_pb2.LogoutResponse:
        """Invalidates a refresh token by marking it as revoked."""
        try:
            code = await asyncio.to_thread(self._logout_db_sync, request.refresh_token)
        except Exception:
            logger.exception("Unexpected error in Logout RPC")
            context.set_code(grpc.StatusCode.INTERNAL)
            context.set_details("Internal service error")
            return auth_pb2.LogoutResponse(success=False)

        if code != AuthErrorCode.SUCCESS:
            context.set_code(grpc.StatusCode.INTERNAL)
            context.set_details("Failed to persist logout")
            return auth_pb2.LogoutResponse(success=False)

        return auth_pb2.LogoutResponse(success=True)

    def _update_profile_db_sync(
        self, user_id: str, name: str, avatar_url: str = None
    ) -> AuthErrorCode:
        with self.session_factory() as db:
            user = db.query(User).filter(User.id == user_id).first()
            if not user:
                return AuthErrorCode.USER_NOT_FOUND
            try:
                user.name = name
                if avatar_url is not None:
                    user.avatar_url = avatar_url
                db.commit()
                return AuthErrorCode.SUCCESS
            except Exception:
                db.rollback()
                return AuthErrorCode.DB_ERROR

    @with_identity(verified_only=True)
    async def UpdateProfile(
        self, request: auth_pb2.UpdateProfileRequest, context, identity
    ) -> auth_pb2.UpdateProfileResponse:
        user_id = identity["user_id"]
        code = await asyncio.to_thread(
            self._update_profile_db_sync, user_id, request.name, request.avatar_url
        )
        if code == AuthErrorCode.USER_NOT_FOUND:
            context.set_code(grpc.StatusCode.NOT_FOUND)
            context.set_details("User not found")
            return auth_pb2.UpdateProfileResponse(success=False)
        elif code != AuthErrorCode.SUCCESS:
            context.set_code(grpc.StatusCode.INTERNAL)
            return auth_pb2.UpdateProfileResponse(success=False)

        return auth_pb2.UpdateProfileResponse(success=True)

    def _update_email_db_sync(self, user_id: str, new_email: str) -> AuthErrorCode:
        with self.session_factory() as db:
            user = db.query(User).filter(User.id == user_id).first()
            if not user:
                return AuthErrorCode.USER_NOT_FOUND

            # Check if email is already in use by someone ELSE
            existing = db.query(User).filter(User.email == new_email).first()
            if existing and existing.id != user.id:
                return AuthErrorCode.INVALID_CREDENTIALS  # Conflict

            try:
                user.email = new_email
                db.commit()
                return AuthErrorCode.SUCCESS
            except Exception:
                db.rollback()
                return AuthErrorCode.DB_ERROR

    @with_identity(verified_only=True)
    async def UpdateEmail(
        self, request: auth_pb2.UpdateEmailRequest, context, identity
    ) -> auth_pb2.UpdateEmailResponse:
        user_id = identity["user_id"]
        code = await asyncio.to_thread(
            self._update_email_db_sync, user_id, request.new_email
        )
        if code == AuthErrorCode.INVALID_CREDENTIALS:
            context.set_code(grpc.StatusCode.ALREADY_EXISTS)
            context.set_details("Email already in use")
            return auth_pb2.UpdateEmailResponse(success=False)
        elif code == AuthErrorCode.USER_NOT_FOUND:
            context.set_code(grpc.StatusCode.NOT_FOUND)
            context.set_details("User not found")
            return auth_pb2.UpdateEmailResponse(success=False)
        elif code != AuthErrorCode.SUCCESS:
            context.set_code(grpc.StatusCode.INTERNAL)
            return auth_pb2.UpdateEmailResponse(success=False)

        return auth_pb2.UpdateEmailResponse(success=True)

    def _update_password_db_sync(
        self,
        user_id: str,
        old_pwd: str,
        new_pwd: str,
        current_session_id=None,
        workspace_id=None,
    ) -> AuthErrorCode:
        with self.session_factory() as db:
            user = db.query(User).filter(User.id == uuid.UUID(user_id)).first()
            if not user:
                return AuthErrorCode.USER_NOT_FOUND

            if not verify_password(old_pwd, user.password_hash):
                return AuthErrorCode.INVALID_CREDENTIALS

            try:
                to, name = user.email, user.name or ""
                user.password_hash = hash_password(new_pwd)
                self._revoke_sessions_sync(
                    db, user_id, current_session_id, "password_change"
                )
                db.add(
                    AuditLog(
                        user_id=uuid.UUID(user_id),
                        workspace_id=uuid.UUID(workspace_id) if workspace_id else None,
                        action="password.changed",
                        target_type="user",
                        target_id=user_id,
                    )
                )
                db.commit()
            except Exception:
                db.rollback()
                return AuthErrorCode.DB_ERROR
            self._queue_alert(
                to=to,
                user_name=name,
                title="Mot de passe modifié",
                lines=["Le mot de passe de votre compte vient d'être modifié."],
            )
            return AuthErrorCode.SUCCESS

    @with_identity(verified_only=True)
    async def UpdatePassword(
        self, request: auth_pb2.UpdatePasswordRequest, context, identity
    ) -> auth_pb2.UpdatePasswordResponse:
        user_id = identity["user_id"]
        code = await asyncio.to_thread(
            self._update_password_db_sync,
            user_id,
            request.old_password,
            request.new_password,
            identity.get("session_id"),
            identity.get("workspace_id"),
        )
        if code == AuthErrorCode.INVALID_CREDENTIALS:
            context.set_code(grpc.StatusCode.UNAUTHENTICATED)
            context.set_details("Invalid old password")
            return auth_pb2.UpdatePasswordResponse(success=False)
        elif code == AuthErrorCode.USER_NOT_FOUND:
            context.set_code(grpc.StatusCode.NOT_FOUND)
            context.set_details("User not found")
            return auth_pb2.UpdatePasswordResponse(success=False)
        elif code != AuthErrorCode.SUCCESS:
            context.set_code(grpc.StatusCode.INTERNAL)
            return auth_pb2.UpdatePasswordResponse(success=False)

        return auth_pb2.UpdatePasswordResponse(success=True)

    def _remove_avatar_db_sync(self, user_id: str) -> AuthErrorCode:
        with self.session_factory() as db:
            user = db.query(User).filter(User.id == user_id).first()
            if not user:
                return AuthErrorCode.USER_NOT_FOUND
            try:
                user.avatar_url = None
                db.commit()
                return AuthErrorCode.SUCCESS
            except Exception:
                db.rollback()
                return AuthErrorCode.DB_ERROR

    @with_identity(verified_only=True)
    async def RemoveAvatar(
        self, request: auth_pb2.RemoveAvatarRequest, context, identity
    ) -> auth_pb2.RemoveAvatarResponse:
        user_id = identity["user_id"]
        code = await asyncio.to_thread(self._remove_avatar_db_sync, user_id)
        if code != AuthErrorCode.SUCCESS:
            context.set_code(grpc.StatusCode.INTERNAL)
            return auth_pb2.RemoveAvatarResponse(success=False)
        return auth_pb2.RemoveAvatarResponse(success=True)

    # ------------------------------------------------------------------
    # TOTP / 2FA
    # ------------------------------------------------------------------

    def _start_totp_enrollment_db_sync(self, user_id: str):
        with self.session_factory() as db:
            user = db.query(User).filter(User.id == uuid.UUID(user_id)).first()
            if not user:
                return AuthErrorCode.USER_NOT_FOUND, None, None

            secret = pyotp.random_base32()
            otpauth_uri = pyotp.totp.TOTP(secret).provisioning_uri(
                name=user.email, issuer_name="Aegis AI"
            )
            try:
                user.totp_secret_encrypted = encrypt_secret(secret)
                db.commit()
                return AuthErrorCode.SUCCESS, secret, otpauth_uri
            except Exception:
                db.rollback()
                return AuthErrorCode.DB_ERROR, None, None

    @with_identity(verified_only=True)
    async def StartTotpEnrollment(
        self, request: auth_pb2.StartTotpEnrollmentRequest, context, identity
    ) -> auth_pb2.StartTotpEnrollmentResponse:
        user_id = identity["user_id"]
        code, secret, otpauth_uri = await asyncio.to_thread(
            self._start_totp_enrollment_db_sync, user_id
        )
        if code == AuthErrorCode.USER_NOT_FOUND:
            context.set_code(grpc.StatusCode.NOT_FOUND)
            context.set_details("User not found")
            return auth_pb2.StartTotpEnrollmentResponse()
        elif code != AuthErrorCode.SUCCESS:
            context.set_code(grpc.StatusCode.INTERNAL)
            return auth_pb2.StartTotpEnrollmentResponse()

        return auth_pb2.StartTotpEnrollmentResponse(
            secret=secret, otpauth_uri=otpauth_uri
        )

    def _confirm_totp_enrollment_db_sync(
        self,
        user_id: str,
        code: str,
        current_session_id: str | None = None,
        workspace_id: str | None = None,
    ) -> tuple[AuthErrorCode, list[str]]:
        with self.session_factory() as db:
            user = db.query(User).filter(User.id == uuid.UUID(user_id)).first()
            if not user:
                return AuthErrorCode.USER_NOT_FOUND, []
            if user.totp_secret_encrypted is None:
                return AuthErrorCode.INVALID_INPUT, []
            if not verify_and_consume_totp_code(user, code):
                return AuthErrorCode.INVALID_CREDENTIALS, []
            try:
                user.totp_enabled_at = datetime.now(timezone.utc)
                to, name = user.email, user.name or ""
                self._revoke_sessions_sync(
                    db, user_id, current_session_id, "totp_enabled"
                )
                db.add(
                    AuditLog(
                        user_id=uuid.UUID(user_id),
                        workspace_id=uuid.UUID(workspace_id) if workspace_id else None,
                        action="totp.enabled",
                        target_type="user",
                        target_id=user_id,
                    )
                )
                codes = recovery_codes.replace_codes(db, user.id)
                db.commit()
            except Exception:
                db.rollback()
                return AuthErrorCode.DB_ERROR, []
            self._queue_alert(
                to=to,
                user_name=name,
                title="Authentification à deux facteurs activée",
                lines=[
                    "L'authentification à deux facteurs vient d'être activée sur "
                    "votre compte."
                ],
            )
            return AuthErrorCode.SUCCESS, codes

    @with_identity(verified_only=True)
    async def ConfirmTotpEnrollment(
        self, request: auth_pb2.ConfirmTotpEnrollmentRequest, context, identity
    ) -> auth_pb2.ConfirmTotpEnrollmentResponse:
        user_id = identity["user_id"]
        code, codes = await asyncio.to_thread(
            self._confirm_totp_enrollment_db_sync,
            user_id,
            request.code,
            identity.get("session_id"),
            identity.get("workspace_id"),
        )
        if code == AuthErrorCode.USER_NOT_FOUND:
            context.set_code(grpc.StatusCode.NOT_FOUND)
            context.set_details("User not found")
            return auth_pb2.ConfirmTotpEnrollmentResponse(success=False)
        elif code == AuthErrorCode.INVALID_INPUT:
            context.set_code(grpc.StatusCode.FAILED_PRECONDITION)
            context.set_details("No TOTP enrollment in progress")
            return auth_pb2.ConfirmTotpEnrollmentResponse(success=False)
        elif code == AuthErrorCode.INVALID_CREDENTIALS:
            context.set_code(grpc.StatusCode.INVALID_ARGUMENT)
            context.set_details("Invalid TOTP code")
            return auth_pb2.ConfirmTotpEnrollmentResponse(success=False)
        elif code != AuthErrorCode.SUCCESS:
            context.set_code(grpc.StatusCode.INTERNAL)
            return auth_pb2.ConfirmTotpEnrollmentResponse(success=False)

        return auth_pb2.ConfirmTotpEnrollmentResponse(
            success=True, recovery_codes=codes
        )

    def _disable_totp_db_sync(
        self,
        user_id: str,
        password: str,
        code: str,
        current_session_id: str | None = None,
        workspace_id: str | None = None,
    ) -> AuthErrorCode:
        with self.session_factory() as db:
            user = (
                db.query(User)
                .filter(User.id == uuid.UUID(user_id))
                .with_for_update()
                .first()
            )
            if not user:
                return AuthErrorCode.USER_NOT_FOUND
            if user.totp_secret_encrypted is None:
                return AuthErrorCode.INVALID_INPUT
            if not verify_password(password, user.password_hash):
                return AuthErrorCode.INVALID_CREDENTIALS
            if not verify_and_consume_totp_code(user, code):
                return AuthErrorCode.INVALID_TOKEN

            try:
                user.totp_secret_encrypted = None
                to, name = user.email, user.name or ""
                user.totp_enabled_at = None
                user.totp_last_used_step = None
                # Codes live while any second factor remains (a passkey).
                if self._passkey_count(db, user.id) == 0:
                    db.execute(
                        delete(RecoveryCode).where(RecoveryCode.user_id == user.id)
                    )
                self._revoke_sessions_sync(
                    db, user_id, current_session_id, "totp_disabled"
                )
                db.add(
                    AuditLog(
                        user_id=uuid.UUID(user_id),
                        workspace_id=uuid.UUID(workspace_id) if workspace_id else None,
                        action="totp.disabled",
                        target_type="user",
                        target_id=user_id,
                    )
                )
                db.commit()
            except Exception:
                db.rollback()
                return AuthErrorCode.DB_ERROR
            self._queue_alert(
                to=to,
                user_name=name,
                title="Authentification à deux facteurs désactivée",
                lines=[
                    "L'authentification à deux facteurs vient d'être désactivée "
                    "sur votre compte."
                ],
            )
            return AuthErrorCode.SUCCESS

    @with_identity(verified_only=True)
    async def DisableTotp(
        self, request: auth_pb2.DisableTotpRequest, context, identity
    ) -> auth_pb2.DisableTotpResponse:
        user_id = identity["user_id"]
        code = await asyncio.to_thread(
            self._disable_totp_db_sync,
            user_id,
            request.password,
            request.code,
            identity.get("session_id"),
            identity.get("workspace_id"),
        )
        if code == AuthErrorCode.USER_NOT_FOUND:
            context.set_code(grpc.StatusCode.NOT_FOUND)
            context.set_details("User not found")
            return auth_pb2.DisableTotpResponse(success=False)
        elif code == AuthErrorCode.INVALID_INPUT:
            context.set_code(grpc.StatusCode.FAILED_PRECONDITION)
            context.set_details("TOTP is not enabled")
            return auth_pb2.DisableTotpResponse(success=False)
        elif code == AuthErrorCode.INVALID_CREDENTIALS:
            context.set_code(grpc.StatusCode.UNAUTHENTICATED)
            context.set_details("Invalid password")
            return auth_pb2.DisableTotpResponse(success=False)
        elif code == AuthErrorCode.INVALID_TOKEN:
            context.set_code(grpc.StatusCode.INVALID_ARGUMENT)
            context.set_details("Invalid TOTP code")
            return auth_pb2.DisableTotpResponse(success=False)
        elif code != AuthErrorCode.SUCCESS:
            context.set_code(grpc.StatusCode.INTERNAL)
            return auth_pb2.DisableTotpResponse(success=False)

        return auth_pb2.DisableTotpResponse(success=True)

    def _reset_member_security_db_sync(
        self,
        owner_id: str,
        workspace_id: str,
        target_id: str,
        owner_password: str,
        ip_address: str | None,
    ) -> tuple[AuthErrorCode, dict | None]:
        """Wipe a managed member's 2FA in one transaction (see ResetMemberSecurity).

        Returns (code, email_data); email_data is only set on SUCCESS.
        """
        owner_uuid = uuid.UUID(owner_id)
        target_uuid = uuid.UUID(target_id)
        with self.session_factory() as db:
            try:
                workspace = (
                    db.query(Workspace)
                    .filter(Workspace.id == uuid.UUID(workspace_id))
                    .with_for_update()
                    .first()
                )
                if (
                    not workspace
                    or workspace.visibility != "shared"
                    or workspace.owner_id != owner_uuid
                ):
                    return AuthErrorCode.FORBIDDEN, None

                # Atomic: every attempt is counted BEFORE the password is
                # checked, so parallel requests cannot all slip under the limit.
                # The counter is only cleared by a completed reset.
                try:
                    allowed = owner_reset_rate_limit.acquire_attempt(owner_id)
                except owner_reset_rate_limit.ThrottleUnavailable:
                    return AuthErrorCode.UNAVAILABLE, None
                if not allowed:
                    return AuthErrorCode.RATE_LIMITED, None

                owner = db.get(User, owner_uuid)
                if not owner or not verify_password(
                    owner_password, owner.password_hash
                ):
                    return AuthErrorCode.INVALID_CREDENTIALS, None

                if target_uuid == owner_uuid:
                    return AuthErrorCode.INVALID_INPUT, None
                # One NOT_FOUND for unknown, non-member and unmanaged accounts
                # (see services.security_management for the rule).
                membership = db.get(WorkspaceMembership, (target_uuid, workspace.id))
                if membership is None:
                    return AuthErrorCode.NOT_FOUND, None
                if membership.role == UserRole.owner:
                    return AuthErrorCode.INVALID_INPUT, None
                if not is_security_managed_by(db, target_uuid, workspace.id):
                    return AuthErrorCode.NOT_FOUND, None
                target = (
                    db.query(User)
                    .filter(User.id == target_uuid)
                    .with_for_update()
                    .first()
                )
                if target is None:
                    return AuthErrorCode.NOT_FOUND, None

                target.totp_secret_encrypted = None
                target.totp_enabled_at = None
                target.totp_last_used_step = None
                db.execute(
                    delete(WebauthnCredential).where(
                        WebauthnCredential.user_id == target_uuid
                    )
                )
                db.execute(
                    delete(RecoveryCode).where(RecoveryCode.user_id == target_uuid)
                )
                db.execute(
                    delete(TrustedDevice).where(TrustedDevice.user_id == target_uuid)
                )
                self._revoke_sessions_sync(db, target_id, None, "security_reset")
                # Legacy refresh tokens predating sessions have no session to kill.
                db.query(RefreshToken).filter(
                    RefreshToken.user_id == target_uuid,
                    RefreshToken.session_id.is_(None),
                    RefreshToken.revoked == False,  # noqa: E712
                ).update({"revoked": True}, synchronize_session=False)
                reset_at = datetime.now(timezone.utc)
                db.add(
                    AuditLog(
                        user_id=owner_uuid,
                        workspace_id=workspace.id,
                        action="security.reset_by_owner",
                        target_type="user",
                        target_id=target_id,
                        ip_address=_sanitize_ip(ip_address),
                    )
                )
                email_data = {
                    "email": target.email,
                    "name": (target.name or "").strip() or target.email.split("@")[0],
                    "workspace_name": workspace.name,
                    "reset_at": reset_at,
                }
                db.commit()
            except Exception:
                db.rollback()
                logger.exception("Database error during member security reset")
                return AuthErrorCode.DB_ERROR, None

        # Completed reset: only now is the owner's counter cleared. Best effort,
        # the reset is committed and the key expires on its own.
        try:
            owner_reset_rate_limit.reset(owner_id)
        except owner_reset_rate_limit.ThrottleUnavailable:
            pass
        return AuthErrorCode.SUCCESS, email_data

    @with_identity(verified_only=True)
    async def ResetMemberSecurity(
        self, request: auth_pb2.ResetMemberSecurityRequest, context, identity
    ) -> auth_pb2.ResetMemberSecurityResponse:
        """Owner wipes a managed member's TOTP, passkeys and recovery codes."""
        fail = auth_pb2.ResetMemberSecurityResponse(success=False)
        try:
            owner_id = str(uuid.UUID(identity["user_id"]))
            workspace_id = str(uuid.UUID(identity["workspace_id"]))
            target_id = str(uuid.UUID(request.user_id))
        except (ValueError, KeyError, TypeError):
            context.set_code(grpc.StatusCode.INVALID_ARGUMENT)
            context.set_details("Invalid user id")
            return fail

        ip_address, _ = self._extract_client_metadata(context)
        try:
            code, email_data = await asyncio.to_thread(
                self._reset_member_security_db_sync,
                owner_id,
                workspace_id,
                target_id,
                request.owner_password,
                ip_address,
            )
        except Exception:
            logger.exception("Unexpected error in ResetMemberSecurity RPC")
            context.set_code(grpc.StatusCode.INTERNAL)
            context.set_details("Internal service error")
            return fail

        outcomes = {
            AuthErrorCode.RATE_LIMITED: (
                grpc.StatusCode.RESOURCE_EXHAUSTED,
                "Too many failed attempts, try again later",
            ),
            AuthErrorCode.UNAVAILABLE: (
                grpc.StatusCode.UNAVAILABLE,
                "Service temporarily unavailable",
            ),
            AuthErrorCode.FORBIDDEN: (
                grpc.StatusCode.PERMISSION_DENIED,
                "Only the workspace owner can do this",
            ),
            AuthErrorCode.INVALID_CREDENTIALS: (
                grpc.StatusCode.UNAUTHENTICATED,
                "Invalid password",
            ),
            AuthErrorCode.INVALID_INPUT: (
                grpc.StatusCode.FAILED_PRECONDITION,
                "This member's security cannot be reset",
            ),
            AuthErrorCode.NOT_FOUND: (
                grpc.StatusCode.NOT_FOUND,
                "Member not found",
            ),
        }
        if code in outcomes:
            status, details = outcomes[code]
            context.set_code(status)
            context.set_details(details)
            return fail
        if code != AuthErrorCode.SUCCESS or email_data is None:
            context.set_code(grpc.StatusCode.INTERNAL)
            context.set_details("Internal service error")
            return fail

        # The reset is committed: a mail failure must not turn it into an error.
        try:
            await asyncio.to_thread(
                send_security_reset_email,
                to=email_data["email"],
                user_name=email_data["name"],
                workspace_name=email_data["workspace_name"],
                reset_at=email_data["reset_at"],
                email_service=self.email_service,
            )
        except Exception as exc:
            logger.warning("Security reset email not sent: %s", type(exc).__name__)
        return auth_pb2.ResetMemberSecurityResponse(success=True)

    # ------------------------------------------------------------------
    # Self-service second-factor recovery (delayed, cancellable, by email)
    # ------------------------------------------------------------------

    @staticmethod
    def _is_self_managed(db, user_id) -> bool:
        """5a rule: member of a workspace, not its owner, owns no private one."""
        workspace_ids = [
            row[0]
            for row in db.query(WorkspaceMembership.workspace_id)
            .filter(WorkspaceMembership.user_id == user_id)
            .all()
        ]
        for workspace_id in workspace_ids:
            workspace = db.get(Workspace, workspace_id)
            if workspace is not None and security_managed_ids(db, workspace, [user_id]):
                return True
        return False

    def _request_recovery_db_sync(self, email: str, ip_address: str | None):
        """Create a recovery request; returns email data or None (always silent)."""
        email_norm = unicodedata.normalize("NFKC", (email or "")).strip().casefold()
        if not email_norm or len(email_norm) > 320:
            return None
        try:
            if not recovery_rate_limit.acquire_request_email(email_norm):
                return None
        except recovery_rate_limit.ThrottleUnavailable:
            return None

        with self.session_factory() as db:
            try:
                user = (
                    db.query(User)
                    .filter(func.lower(User.email) == email_norm)
                    .with_for_update()
                    .first()
                )
                if (
                    user is None
                    or not user.is_active
                    or user.activation_status != UserActivationStatus.active
                ):
                    return None
                if (
                    user.totp_enabled_at is None
                    and self._passkey_count(db, user.id) == 0
                ):
                    return None
                if self._is_self_managed(db, user.id):
                    return None

                now = datetime.now(timezone.utc)
                # A re-request must not restart the delay: the new request
                # inherits the oldest still-usable executable_at.
                inherited: list[datetime] = []
                for prior in (
                    db.query(SecurityRecoveryRequest)
                    .filter(
                        SecurityRecoveryRequest.user_id == user.id,
                        SecurityRecoveryRequest.cancelled_at.is_(None),
                        SecurityRecoveryRequest.completed_at.is_(None),
                    )
                    .all()
                ):
                    if _utc(prior.expires_at) > now:
                        inherited.append(_utc(prior.executable_at))
                    prior.cancelled_at = now

                token = generate_opaque_token("aegis_rec_")
                executable_at = min(inherited + [now + timedelta(hours=72)])
                db.add(
                    SecurityRecoveryRequest(
                        user_id=user.id,
                        token_hash=hash_token(token),
                        executable_at=executable_at,
                        expires_at=now + timedelta(days=7),
                        created_at=now,
                        requested_ip=_sanitize_ip(ip_address),
                    )
                )
                notify_users(
                    db,
                    [user.id],
                    "security_recovery_requested",
                    {"executable_at": executable_at.isoformat()},
                )
                db.add(
                    AuditLog(
                        user_id=user.id,
                        workspace_id=user.workspace_id,
                        action="security.recovery_requested",
                        target_type="user",
                        target_id=str(user.id),
                        ip_address=_sanitize_ip(ip_address),
                    )
                )
                data = {
                    "email": user.email,
                    "name": (user.name or "").strip() or user.email.split("@")[0],
                    "executable_at": executable_at,
                    "token": token,
                }
                db.commit()
                return data
            except Exception as exc:
                db.rollback()
                logger.error("Security recovery request failed: %s", type(exc).__name__)
                return None

    async def _request_recovery_background(
        self, email: str, ip_address: str | None
    ) -> None:
        try:
            data = await asyncio.to_thread(
                self._request_recovery_db_sync, email, ip_address
            )
            if data is None:
                return
            url = build_security_recovery_url(data["token"])
            await asyncio.to_thread(
                send_security_recovery_requested_email,
                to=data["email"],
                user_name=data["name"],
                executable_at=data["executable_at"],
                finalize_url=url,
                cancel_url=url,
                email_service=self.email_service,
            )
        except Exception as exc:
            logger.warning(
                "Security recovery request background task failed: %s",
                type(exc).__name__,
            )

    async def RequestSecurityRecovery(
        self, request: auth_pb2.RequestSecurityRecoveryRequest, context
    ) -> auth_pb2.RequestSecurityRecoveryResponse:
        """Always answers the same, whatever the email is (only the IP cap differs)."""
        ip_address, _ = self._extract_client_metadata(context)
        ip_address = _sanitize_ip(ip_address)
        try:
            allowed = await asyncio.to_thread(
                recovery_rate_limit.acquire_request_ip, ip_address
            )
        except recovery_rate_limit.ThrottleUnavailable:
            return auth_pb2.RequestSecurityRecoveryResponse()
        if not allowed:
            context.set_code(grpc.StatusCode.RESOURCE_EXHAUSTED)
            context.set_details("Too many requests, try again later")
            return auth_pb2.RequestSecurityRecoveryResponse()

        task = asyncio.create_task(
            self._request_recovery_background(request.email, ip_address)
        )
        self._background_tasks.add(task)
        task.add_done_callback(self._on_recovery_task_done)
        return auth_pb2.RequestSecurityRecoveryResponse()

    def _on_recovery_task_done(self, task: "asyncio.Task") -> None:
        self._background_tasks.discard(task)

    @staticmethod
    def _recovery_status(req: SecurityRecoveryRequest) -> str:
        now = datetime.now(timezone.utc)
        if req.completed_at is not None:
            return "completed"
        if req.cancelled_at is not None:
            return "cancelled"
        if now > _utc(req.expires_at):
            return "expired"
        if now >= _utc(req.executable_at):
            return "ready"
        return "pending"

    def _get_recovery_db_sync(self, token: str):
        with self.session_factory() as db:
            req = (
                db.query(SecurityRecoveryRequest)
                .filter(SecurityRecoveryRequest.token_hash == hash_token(token))
                .first()
            )
            if req is None:
                return None
            return (
                self._recovery_status(req),
                _utc(req.executable_at),
                _utc(req.expires_at),
            )

    async def GetSecurityRecovery(
        self, request: auth_pb2.GetSecurityRecoveryRequest, context
    ) -> auth_pb2.GetSecurityRecoveryResponse:
        try:
            result = await asyncio.to_thread(self._get_recovery_db_sync, request.token)
        except Exception as exc:
            logger.error("GetSecurityRecovery failed: %s", type(exc).__name__)
            context.set_code(grpc.StatusCode.INTERNAL)
            context.set_details("Internal service error")
            return auth_pb2.GetSecurityRecoveryResponse()
        if result is None:
            context.set_code(grpc.StatusCode.NOT_FOUND)
            context.set_details("Recovery request not found")
            return auth_pb2.GetSecurityRecoveryResponse()
        status, executable_at, expires_at = result
        response = auth_pb2.GetSecurityRecoveryResponse(status=status)
        response.executable_at.FromDatetime(executable_at)
        response.expires_at.FromDatetime(expires_at)
        return response

    def _cancel_recovery_db_sync(self, token: str, ip_address: str | None):
        with self.session_factory() as db:
            try:
                found = (
                    db.query(SecurityRecoveryRequest)
                    .filter(SecurityRecoveryRequest.token_hash == hash_token(token))
                    .first()
                )
                if found is None:
                    return AuthErrorCode.NOT_FOUND
                # Same lock as completion: a cancel and a completion serialize.
                user = (
                    db.query(User)
                    .filter(User.id == found.user_id)
                    .with_for_update()
                    .first()
                )
                req = (
                    db.query(SecurityRecoveryRequest)
                    .filter(SecurityRecoveryRequest.id == found.id)
                    .populate_existing()
                    .first()
                )
                if req is None or user is None:
                    return AuthErrorCode.NOT_FOUND
                if req.completed_at is not None:
                    return AuthErrorCode.INVALID_INPUT
                if req.cancelled_at is not None:
                    return AuthErrorCode.SUCCESS
                req.cancelled_at = datetime.now(timezone.utc)
                db.add(
                    AuditLog(
                        user_id=user.id,
                        workspace_id=user.workspace_id,
                        action="security.recovery_cancelled",
                        target_type="user",
                        target_id=str(user.id),
                        ip_address=_sanitize_ip(ip_address),
                    )
                )
                db.commit()
                return AuthErrorCode.SUCCESS
            except Exception as exc:
                db.rollback()
                logger.error("Security recovery cancel failed: %s", type(exc).__name__)
                return AuthErrorCode.DB_ERROR

    async def CancelSecurityRecovery(
        self, request: auth_pb2.CancelSecurityRecoveryRequest, context
    ) -> auth_pb2.CancelSecurityRecoveryResponse:
        fail = auth_pb2.CancelSecurityRecoveryResponse(success=False)
        ip_address, _ = self._extract_client_metadata(context)
        try:
            code = await asyncio.to_thread(
                self._cancel_recovery_db_sync, request.token, ip_address
            )
        except Exception as exc:
            logger.error("CancelSecurityRecovery failed: %s", type(exc).__name__)
            code = AuthErrorCode.DB_ERROR
        if code == AuthErrorCode.SUCCESS:
            return auth_pb2.CancelSecurityRecoveryResponse(success=True)
        if code == AuthErrorCode.NOT_FOUND:
            context.set_code(grpc.StatusCode.NOT_FOUND)
            context.set_details("Recovery request not found")
        elif code == AuthErrorCode.INVALID_INPUT:
            context.set_code(grpc.StatusCode.FAILED_PRECONDITION)
            context.set_details("Recovery already completed")
        else:
            context.set_code(grpc.StatusCode.INTERNAL)
            context.set_details("Internal service error")
        return fail

    def _cancel_my_recovery_db_sync(self, user_id: str, ip_address: str | None) -> int:
        user_uuid = uuid.UUID(user_id)
        with self.session_factory() as db:
            try:
                user = (
                    db.query(User)
                    .filter(User.id == user_uuid)
                    .with_for_update()
                    .first()
                )
                if user is None:
                    return 0
                now = datetime.now(timezone.utc)
                pending = [
                    r
                    for r in db.query(SecurityRecoveryRequest)
                    .filter(
                        SecurityRecoveryRequest.user_id == user_uuid,
                        SecurityRecoveryRequest.cancelled_at.is_(None),
                        SecurityRecoveryRequest.completed_at.is_(None),
                    )
                    .populate_existing()
                    .all()
                    if _utc(r.expires_at) > now
                ]
                for req in pending:
                    req.cancelled_at = now
                    db.add(
                        AuditLog(
                            user_id=user_uuid,
                            workspace_id=user.workspace_id,
                            action="security.recovery_cancelled",
                            target_type="user",
                            target_id=user_id,
                            ip_address=_sanitize_ip(ip_address),
                        )
                    )
                db.commit()
                return len(pending)
            except Exception:
                db.rollback()
                raise

    @with_identity(verified_only=True)
    async def CancelMySecurityRecovery(
        self, request, context, identity
    ) -> auth_pb2.CancelMySecurityRecoveryResponse:
        """Cancel the caller's own pending recovery requests (and only theirs)."""
        ip_address, _ = self._extract_client_metadata(context)
        try:
            count = await asyncio.to_thread(
                self._cancel_my_recovery_db_sync, identity["user_id"], ip_address
            )
        except Exception as exc:
            logger.error("CancelMySecurityRecovery failed: %s", type(exc).__name__)
            context.set_code(grpc.StatusCode.INTERNAL)
            context.set_details("Internal service error")
            return auth_pb2.CancelMySecurityRecoveryResponse()
        return auth_pb2.CancelMySecurityRecoveryResponse(cancelled_count=count)

    def _complete_recovery_db_sync(
        self, token: str, password: str, ip_address: str | None
    ) -> tuple[AuthErrorCode, dict | None]:
        """Finalize a recovery; returns (code, email_data), data only on SUCCESS."""
        try:
            if not recovery_rate_limit.acquire_complete_ip(ip_address):
                return AuthErrorCode.RATE_LIMITED, None
        except recovery_rate_limit.ThrottleUnavailable:
            return AuthErrorCode.UNAVAILABLE, None

        token_hash = hash_token(token or "")
        with self.session_factory() as db:
            try:
                found = (
                    db.query(SecurityRecoveryRequest)
                    .filter(SecurityRecoveryRequest.token_hash == token_hash)
                    .first()
                )
                if found is None:
                    return AuthErrorCode.NOT_FOUND, None

                user = (
                    db.query(User)
                    .filter(User.id == found.user_id)
                    .with_for_update()
                    .first()
                )
                # Re-read under the lock: a concurrent completion/cancel that
                # committed first must be seen, not the stale pre-lock row.
                req = (
                    db.query(SecurityRecoveryRequest)
                    .filter(SecurityRecoveryRequest.id == found.id)
                    .populate_existing()
                    .first()
                )
                now = datetime.now(timezone.utc)
                if (
                    req is None
                    or user is None
                    or req.cancelled_at is not None
                    or req.completed_at is not None
                    or now > _utc(req.expires_at)
                ):
                    return AuthErrorCode.NOT_FOUND, None
                if (
                    not user.is_active
                    or user.activation_status != UserActivationStatus.active
                ):
                    return AuthErrorCode.NOT_FOUND, None
                if self._is_self_managed(db, user.id):
                    return AuthErrorCode.NOT_FOUND, None
                if now < _utc(req.executable_at):
                    return AuthErrorCode.INVALID_INPUT, None
                # Counted (atomic) right before the password check, once every
                # state check passed, so early/invalid calls burn no attempt. It
                # lives until the request expires and is only cleared by a
                # completion.
                ttl = int(
                    (
                        _utc(found.expires_at) - datetime.now(timezone.utc)
                    ).total_seconds()
                )
                try:
                    allowed = recovery_rate_limit.acquire_complete_token(
                        token_hash, ttl
                    )
                except recovery_rate_limit.ThrottleUnavailable:
                    return AuthErrorCode.UNAVAILABLE, None
                if not allowed:
                    return AuthErrorCode.RATE_LIMITED, None

                if not verify_password(password or "", user.password_hash):
                    return AuthErrorCode.INVALID_CREDENTIALS, None

                user_id = user.id
                user.totp_secret_encrypted = None
                user.totp_enabled_at = None
                user.totp_last_used_step = None
                db.execute(
                    delete(WebauthnCredential).where(
                        WebauthnCredential.user_id == user_id
                    )
                )
                db.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user_id))
                db.execute(
                    delete(TrustedDevice).where(TrustedDevice.user_id == user_id)
                )
                self._revoke_sessions_sync(db, str(user_id), None, "security_recovery")
                # Legacy refresh tokens predating sessions have no session to kill.
                db.query(RefreshToken).filter(
                    RefreshToken.user_id == user_id,
                    RefreshToken.session_id.is_(None),
                    RefreshToken.revoked == False,  # noqa: E712
                ).update({"revoked": True}, synchronize_session=False)
                req.completed_at = now
                db.add(
                    AuditLog(
                        user_id=user_id,
                        workspace_id=user.workspace_id,
                        action="security.recovery_completed",
                        target_type="user",
                        target_id=str(user_id),
                        ip_address=_sanitize_ip(ip_address),
                    )
                )
                email_data = {
                    "email": user.email,
                    "name": (user.name or "").strip() or user.email.split("@")[0],
                }
                db.commit()
            except Exception as exc:
                db.rollback()
                logger.error(
                    "Security recovery completion failed: %s", type(exc).__name__
                )
                return AuthErrorCode.DB_ERROR, None

        # Committed: only now is the attempts counter cleared (best effort, the
        # key expires with the request anyway).
        try:
            recovery_rate_limit.reset_complete_token(token_hash)
        except recovery_rate_limit.ThrottleUnavailable:
            pass
        return AuthErrorCode.SUCCESS, email_data

    async def CompleteSecurityRecovery(
        self, request: auth_pb2.CompleteSecurityRecoveryRequest, context
    ) -> auth_pb2.CompleteSecurityRecoveryResponse:
        fail = auth_pb2.CompleteSecurityRecoveryResponse(success=False)
        ip_address, _ = self._extract_client_metadata(context)
        try:
            code, email_data = await asyncio.to_thread(
                self._complete_recovery_db_sync,
                request.token,
                request.password,
                _sanitize_ip(ip_address),
            )
        except Exception as exc:
            logger.error("CompleteSecurityRecovery failed: %s", type(exc).__name__)
            context.set_code(grpc.StatusCode.INTERNAL)
            context.set_details("Internal service error")
            return fail

        outcomes = {
            AuthErrorCode.RATE_LIMITED: (
                grpc.StatusCode.RESOURCE_EXHAUSTED,
                "Too many attempts, try again later",
            ),
            AuthErrorCode.UNAVAILABLE: (
                grpc.StatusCode.UNAVAILABLE,
                "Service temporarily unavailable",
            ),
            AuthErrorCode.NOT_FOUND: (
                grpc.StatusCode.NOT_FOUND,
                "Recovery request not found",
            ),
            AuthErrorCode.INVALID_INPUT: (
                grpc.StatusCode.FAILED_PRECONDITION,
                "Recovery is not available yet",
            ),
            AuthErrorCode.INVALID_CREDENTIALS: (
                grpc.StatusCode.UNAUTHENTICATED,
                "Invalid password",
            ),
        }
        if code in outcomes:
            status, details = outcomes[code]
            context.set_code(status)
            context.set_details(details)
            return fail
        if code != AuthErrorCode.SUCCESS or email_data is None:
            context.set_code(grpc.StatusCode.INTERNAL)
            context.set_details("Internal service error")
            return fail

        # Committed: a mail failure must not turn it into an error.
        try:
            await asyncio.to_thread(
                send_security_recovery_completed_email,
                to=email_data["email"],
                user_name=email_data["name"],
                email_service=self.email_service,
            )
        except Exception as exc:
            logger.warning(
                "Security recovery confirmation email not sent: %s",
                type(exc).__name__,
            )
        return auth_pb2.CompleteSecurityRecoveryResponse(success=True)

    def _regenerate_recovery_codes_db_sync(
        self,
        user_id: str,
        password: str,
        code: str,
        workspace_id: str | None = None,
    ) -> tuple[AuthErrorCode, list[str]]:
        with self.session_factory() as db:
            user = db.query(User).filter(User.id == uuid.UUID(user_id)).first()
            if not user:
                return AuthErrorCode.USER_NOT_FOUND, []
            totp_active = (
                user.totp_enabled_at is not None
                and user.totp_secret_encrypted is not None
            )
            if not totp_active and self._passkey_count(db, user.id) == 0:
                return AuthErrorCode.INVALID_INPUT, []
            if not verify_password(password, user.password_hash):
                return AuthErrorCode.INVALID_CREDENTIALS, []
            # A passkey-only account has no TOTP code to give: password suffices.
            if totp_active and not verify_and_consume_totp_code(user, code):
                return AuthErrorCode.INVALID_TOKEN, []

            try:
                to, name = user.email, user.name or ""
                codes = recovery_codes.replace_codes(db, user.id)
                db.add(
                    AuditLog(
                        user_id=uuid.UUID(user_id),
                        workspace_id=uuid.UUID(workspace_id) if workspace_id else None,
                        action="totp.recovery_regenerated",
                        target_type="user",
                        target_id=user_id,
                    )
                )
                db.commit()
            except Exception:
                db.rollback()
                return AuthErrorCode.DB_ERROR, []
            self._queue_alert(
                to=to,
                user_name=name,
                title="Codes de secours régénérés",
                lines=[
                    "De nouveaux codes de secours ont été générés ; les "
                    "précédents ne fonctionnent plus."
                ],
            )
            return AuthErrorCode.SUCCESS, codes

    @with_identity(verified_only=True)
    async def RegenerateRecoveryCodes(
        self, request: auth_pb2.RegenerateRecoveryCodesRequest, context, identity
    ) -> auth_pb2.RegenerateRecoveryCodesResponse:
        code, codes = await asyncio.to_thread(
            self._regenerate_recovery_codes_db_sync,
            identity["user_id"],
            request.password,
            request.code,
            identity.get("workspace_id"),
        )
        if code == AuthErrorCode.USER_NOT_FOUND:
            context.set_code(grpc.StatusCode.NOT_FOUND)
            context.set_details("User not found")
        elif code == AuthErrorCode.INVALID_INPUT:
            context.set_code(grpc.StatusCode.FAILED_PRECONDITION)
            context.set_details("No second factor is enabled")
        elif code == AuthErrorCode.INVALID_CREDENTIALS:
            context.set_code(grpc.StatusCode.UNAUTHENTICATED)
            context.set_details("Invalid password")
        elif code == AuthErrorCode.INVALID_TOKEN:
            context.set_code(grpc.StatusCode.INVALID_ARGUMENT)
            context.set_details("Invalid TOTP code")
        elif code != AuthErrorCode.SUCCESS:
            context.set_code(grpc.StatusCode.INTERNAL)
        else:
            return auth_pb2.RegenerateRecoveryCodesResponse(recovery_codes=codes)
        return auth_pb2.RegenerateRecoveryCodesResponse()

    # ------------------------------------------------------------------
    # Passkeys (registration, list, delete)
    # ------------------------------------------------------------------

    @staticmethod
    def _passkey_count(db, user_id) -> int:
        return (
            db.query(func.count(WebauthnCredential.id))
            .filter(WebauthnCredential.user_id == user_id)
            .scalar()
            or 0
        )

    @staticmethod
    def _passkey_info(cred: WebauthnCredential) -> auth_pb2.PasskeyInfo:
        def _utc(value):
            if value is not None and value.tzinfo is None:
                return value.replace(tzinfo=timezone.utc)
            return value

        info = auth_pb2.PasskeyInfo(id=str(cred.id), name=cred.name)
        if cred.created_at:
            info.created_at.FromDatetime(_utc(cred.created_at))
        if cred.last_used_at:
            info.last_used_at.FromDatetime(_utc(cred.last_used_at))
        return info

    @staticmethod
    def _registration_challenge_id(user_id: str) -> str:
        # One pending registration per user; bound to the caller by construction.
        return f"reg-{uuid.UUID(user_id).hex}"

    def _start_passkey_registration_db_sync(self, user_id: str, password: str):
        with self.session_factory() as db:
            user = db.query(User).filter(User.id == uuid.UUID(user_id)).first()
            if not user:
                return AuthErrorCode.USER_NOT_FOUND, ""
            if not verify_password(password, user.password_hash):
                return AuthErrorCode.INVALID_CREDENTIALS, ""
            existing = (
                db.query(WebauthnCredential)
                .filter(WebauthnCredential.user_id == user.id)
                .all()
            )
            options_json, challenge = webauthn_service.registration_options(
                user, existing
            )
            try:
                webauthn_challenges.store(
                    "register",
                    {
                        "user_id": str(user.id),
                        "challenge": webauthn_service.credential_id_to_str(challenge),
                    },
                    challenge_id=self._registration_challenge_id(user_id),
                )
            except webauthn_challenges.ChallengeStoreUnavailable:
                return AuthErrorCode.UNAVAILABLE, ""
            return AuthErrorCode.SUCCESS, options_json

    @with_identity(verified_only=True)
    async def StartPasskeyRegistration(
        self, request: auth_pb2.StartPasskeyRegistrationRequest, context, identity
    ) -> auth_pb2.StartPasskeyRegistrationResponse:
        try:
            code, options_json = await asyncio.to_thread(
                self._start_passkey_registration_db_sync,
                identity["user_id"],
                request.password,
            )
        except Exception as exc:
            logger.error(
                "Unexpected error in StartPasskeyRegistration RPC: %s",
                type(exc).__name__,
            )
            code, options_json = AuthErrorCode.DB_ERROR, ""
        if code == AuthErrorCode.USER_NOT_FOUND:
            context.set_code(grpc.StatusCode.NOT_FOUND)
            context.set_details("User not found")
        elif code == AuthErrorCode.INVALID_CREDENTIALS:
            context.set_code(grpc.StatusCode.UNAUTHENTICATED)
            context.set_details("Invalid password")
        elif code == AuthErrorCode.UNAVAILABLE:
            context.set_code(grpc.StatusCode.UNAVAILABLE)
            context.set_details("Passkeys are temporarily unavailable")
        elif code != AuthErrorCode.SUCCESS:
            context.set_code(grpc.StatusCode.INTERNAL)
            context.set_details("Internal service error")
        else:
            return auth_pb2.StartPasskeyRegistrationResponse(options_json=options_json)
        return auth_pb2.StartPasskeyRegistrationResponse()

    def _finish_passkey_registration_db_sync(
        self,
        user_id: str,
        credential_json: str,
        name: str,
        workspace_id: str | None,
    ):
        """Returns (code, passkey_info | None, recovery_codes)."""
        clean_name = (name or "").replace("\x00", "").strip() or "Passkey"
        if len(clean_name) > PASSKEY_NAME_MAX_LEN:
            return AuthErrorCode.INVALID_INPUT, None, []
        try:
            data = webauthn_challenges.consume(
                self._registration_challenge_id(user_id), "register"
            )
        except webauthn_challenges.ChallengeStoreUnavailable:
            return AuthErrorCode.UNAVAILABLE, None, []
        if not data or data.get("user_id") != user_id:
            return AuthErrorCode.INVALID_INPUT, None, []
        try:
            challenge = webauthn_service.base64url_to_bytes(data["challenge"])
            verified = webauthn_service.verify_registration(credential_json, challenge)
        except Exception:
            return AuthErrorCode.INVALID_INPUT, None, []

        credential_id_str = webauthn_service.credential_id_to_str(
            verified.credential_id
        )
        if len(credential_id_str) > CREDENTIAL_ID_MAX_LEN:
            return AuthErrorCode.INVALID_INPUT, None, []
        with self.session_factory() as db:
            user = (
                db.query(User)
                .filter(User.id == uuid.UUID(user_id))
                .with_for_update()
                .first()
            )
            if not user:
                return AuthErrorCode.USER_NOT_FOUND, None, []
            try:
                cred = WebauthnCredential(
                    user_id=user.id,
                    credential_id=credential_id_str,
                    public_key=verified.public_key,
                    sign_count=verified.sign_count,
                    transports=verified.transports,
                    name=clean_name,
                )
                db.add(cred)
                db.flush()
                codes: list[str] = []
                if not recovery_codes.ever_generated(db, user.id):
                    codes = recovery_codes.replace_codes(db, user.id)
                db.add(
                    AuditLog(
                        user_id=user.id,
                        workspace_id=uuid.UUID(workspace_id) if workspace_id else None,
                        action="passkey.registered",
                        target_type="passkey",
                        target_id=str(cred.id),
                    )
                )
                to, uname = user.email, user.name or ""
                db.commit()
                info = self._passkey_info(cred)
                self._queue_alert(
                    to=to,
                    user_name=uname,
                    title="Passkey ajoutée",
                    lines=[f"Une passkey a été ajoutée à votre compte : {clean_name}"],
                )
                return AuthErrorCode.SUCCESS, info, codes
            except IntegrityError:
                db.rollback()
                return AuthErrorCode.ALREADY_EXISTS, None, []
            except Exception as exc:
                db.rollback()
                logger.error("Failed to store passkey: %s", type(exc).__name__)
                return AuthErrorCode.DB_ERROR, None, []

    @with_identity(verified_only=True)
    async def FinishPasskeyRegistration(
        self, request: auth_pb2.FinishPasskeyRegistrationRequest, context, identity
    ) -> auth_pb2.FinishPasskeyRegistrationResponse:
        try:
            code, info, codes = await asyncio.to_thread(
                self._finish_passkey_registration_db_sync,
                identity["user_id"],
                request.credential_json,
                request.name,
                identity.get("workspace_id"),
            )
        except Exception as exc:
            logger.error(
                "Unexpected error in FinishPasskeyRegistration RPC: %s",
                type(exc).__name__,
            )
            code, info, codes = AuthErrorCode.DB_ERROR, None, []
        if code == AuthErrorCode.USER_NOT_FOUND:
            context.set_code(grpc.StatusCode.NOT_FOUND)
            context.set_details("User not found")
        elif code == AuthErrorCode.INVALID_INPUT:
            context.set_code(grpc.StatusCode.INVALID_ARGUMENT)
            context.set_details("Passkey registration failed")
        elif code == AuthErrorCode.ALREADY_EXISTS:
            context.set_code(grpc.StatusCode.ALREADY_EXISTS)
            context.set_details("This passkey is already registered")
        elif code == AuthErrorCode.UNAVAILABLE:
            context.set_code(grpc.StatusCode.UNAVAILABLE)
            context.set_details("Passkeys are temporarily unavailable")
        elif code != AuthErrorCode.SUCCESS:
            context.set_code(grpc.StatusCode.INTERNAL)
            context.set_details("Internal service error")
        else:
            return auth_pb2.FinishPasskeyRegistrationResponse(
                passkey=info, recovery_codes=codes
            )
        return auth_pb2.FinishPasskeyRegistrationResponse()

    def _list_passkeys_db_sync(self, user_id: str):
        with self.session_factory() as db:
            creds = (
                db.query(WebauthnCredential)
                .filter(WebauthnCredential.user_id == uuid.UUID(user_id))
                .order_by(WebauthnCredential.created_at.asc())
                .all()
            )
            return [self._passkey_info(c) for c in creds]

    @with_identity(verified_only=True)
    async def ListPasskeys(
        self, request: auth_pb2.ListPasskeysRequest, context, identity
    ) -> auth_pb2.ListPasskeysResponse:
        try:
            infos = await asyncio.to_thread(
                self._list_passkeys_db_sync, identity["user_id"]
            )
        except Exception as exc:
            logger.error("Unexpected error in ListPasskeys RPC: %s", type(exc).__name__)
            context.set_code(grpc.StatusCode.INTERNAL)
            context.set_details("Internal service error")
            return auth_pb2.ListPasskeysResponse()
        return auth_pb2.ListPasskeysResponse(passkeys=infos)

    def _delete_passkey_db_sync(
        self,
        user_id: str,
        passkey_id: str,
        password: str,
        workspace_id: str | None,
    ) -> AuthErrorCode:
        with self.session_factory() as db:
            # Row lock: serialises concurrent factor removals so the recovery
            # code decision below sees the other transaction's result.
            user = (
                db.query(User)
                .filter(User.id == uuid.UUID(user_id))
                .with_for_update()
                .first()
            )
            if not user:
                return AuthErrorCode.USER_NOT_FOUND
            if not verify_password(password, user.password_hash):
                return AuthErrorCode.INVALID_CREDENTIALS
            try:
                cred_uuid = uuid.UUID(passkey_id)
            except ValueError:
                return AuthErrorCode.NOT_FOUND
            cred = (
                db.query(WebauthnCredential)
                .filter(
                    WebauthnCredential.id == cred_uuid,
                    WebauthnCredential.user_id == user.id,
                )
                .first()
            )
            if cred is None:
                return AuthErrorCode.NOT_FOUND
            try:
                to, uname, cred_name = user.email, user.name or "", cred.name
                db.delete(cred)
                db.flush()
                # Codes live while a second factor remains (TOTP or a passkey).
                if (
                    user.totp_enabled_at is None
                    and self._passkey_count(db, user.id) == 0
                ):
                    db.execute(
                        delete(RecoveryCode).where(RecoveryCode.user_id == user.id)
                    )
                db.add(
                    AuditLog(
                        user_id=user.id,
                        workspace_id=uuid.UUID(workspace_id) if workspace_id else None,
                        action="passkey.deleted",
                        target_type="passkey",
                        target_id=str(cred_uuid),
                    )
                )
                db.commit()
                self._queue_alert(
                    to=to,
                    user_name=uname,
                    title="Passkey supprimée",
                    lines=[
                        f"Une passkey a été supprimée de votre compte : {cred_name}"
                    ],
                )
                return AuthErrorCode.SUCCESS
            except Exception as exc:
                db.rollback()
                logger.error("Failed to delete passkey: %s", type(exc).__name__)
                return AuthErrorCode.DB_ERROR

    @with_identity(verified_only=True)
    async def DeletePasskey(
        self, request: auth_pb2.DeletePasskeyRequest, context, identity
    ) -> auth_pb2.DeletePasskeyResponse:
        try:
            code = await asyncio.to_thread(
                self._delete_passkey_db_sync,
                identity["user_id"],
                request.id,
                request.password,
                identity.get("workspace_id"),
            )
        except Exception as exc:
            logger.error(
                "Unexpected error in DeletePasskey RPC: %s", type(exc).__name__
            )
            code = AuthErrorCode.DB_ERROR
        if code == AuthErrorCode.USER_NOT_FOUND:
            context.set_code(grpc.StatusCode.NOT_FOUND)
            context.set_details("User not found")
        elif code == AuthErrorCode.INVALID_CREDENTIALS:
            context.set_code(grpc.StatusCode.UNAUTHENTICATED)
            context.set_details("Invalid password")
        elif code == AuthErrorCode.NOT_FOUND:
            context.set_code(grpc.StatusCode.NOT_FOUND)
            context.set_details("Passkey not found")
        elif code != AuthErrorCode.SUCCESS:
            context.set_code(grpc.StatusCode.INTERNAL)
            context.set_details("Internal service error")
        else:
            return auth_pb2.DeletePasskeyResponse(success=True)
        return auth_pb2.DeletePasskeyResponse(success=False)

    # ------------------------------------------------------------------
    # Passkey login (second factor and passwordless)
    # ------------------------------------------------------------------

    _LOGIN_PURPOSES = frozenset({"login", "mfa"})

    @staticmethod
    def _decode_mfa_token(token: str):
        """Return (jti, user_uuid) for a valid mfa_token, else None."""
        try:
            payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
            if payload.get("typ") != "mfa_challenge":
                return None
            return str(payload["jti"]), uuid.UUID(payload["sub"])
        except (jwt.PyJWTError, ValueError, TypeError, KeyError):
            return None

    def _start_passkey_login_mfa_sync(self, mfa_token: str):
        decoded = self._decode_mfa_token(mfa_token)
        if decoded is None:
            return None, AuthErrorCode.INVALID_TOKEN
        jti, user_uuid = decoded
        if is_totp_locked(jti):
            return None, AuthErrorCode.RATE_LIMITED
        with self.session_factory() as db:
            credentials = (
                db.query(WebauthnCredential)
                .filter(WebauthnCredential.user_id == user_uuid)
                .all()
            )
            if not credentials:
                return None, AuthErrorCode.INVALID_INPUT
            options_json, challenge = webauthn_service.authentication_options(
                credentials, require_uv=False
            )
        try:
            challenge_id = webauthn_challenges.store(
                "mfa",
                {
                    "challenge": webauthn_service.credential_id_to_str(challenge),
                    "jti": jti,
                    "user_id": str(user_uuid),
                },
            )
        except webauthn_challenges.ChallengeStoreUnavailable:
            return None, AuthErrorCode.UNAVAILABLE
        return (challenge_id, options_json), AuthErrorCode.SUCCESS

    def _start_passkey_login_sync(self, request, ip_address: str | None):
        if request.mfa_token:
            return self._start_passkey_login_mfa_sync(request.mfa_token)
        try:
            if not passkey_rate_limit.allow_passkey_login_start(ip_address):
                return None, AuthErrorCode.RATE_LIMITED
        except passkey_rate_limit.ThrottleUnavailable:
            return None, AuthErrorCode.UNAVAILABLE
        options_json, challenge = webauthn_service.authentication_options(
            None, require_uv=True
        )
        try:
            challenge_id = webauthn_challenges.store(
                "login",
                {"challenge": webauthn_service.credential_id_to_str(challenge)},
            )
        except webauthn_challenges.ChallengeStoreUnavailable:
            return None, AuthErrorCode.UNAVAILABLE
        return (challenge_id, options_json), AuthErrorCode.SUCCESS

    async def StartPasskeyLogin(
        self, request: auth_pb2.StartPasskeyLoginRequest, context
    ) -> auth_pb2.StartPasskeyLoginResponse:
        """Issues WebAuthn login options (passwordless, or limited to the
        mfa_token's user)."""
        ip_address, _ = self._extract_client_metadata(context)
        ip_address = _sanitize_ip(ip_address)
        try:
            result, code = await asyncio.to_thread(
                self._start_passkey_login_sync, request, ip_address
            )
        except Exception as exc:
            logger.error(
                "Unexpected error in StartPasskeyLogin RPC: %s", type(exc).__name__
            )
            context.set_code(grpc.StatusCode.INTERNAL)
            context.set_details("Internal service error")
            return auth_pb2.StartPasskeyLoginResponse()

        if code == AuthErrorCode.SUCCESS:
            challenge_id, options_json = result
            return auth_pb2.StartPasskeyLoginResponse(
                challenge_id=challenge_id, options_json=options_json
            )
        if code == AuthErrorCode.RATE_LIMITED:
            context.set_code(grpc.StatusCode.RESOURCE_EXHAUSTED)
            context.set_details("Too many attempts")
        elif code == AuthErrorCode.UNAVAILABLE:
            context.set_code(grpc.StatusCode.UNAVAILABLE)
            context.set_details("Passkeys are temporarily unavailable")
        elif code == AuthErrorCode.INVALID_TOKEN:
            context.set_code(grpc.StatusCode.UNAUTHENTICATED)
            context.set_details("Invalid or expired MFA token")
        else:
            context.set_code(grpc.StatusCode.FAILED_PRECONDITION)
            context.set_details("No passkey available")
        return auth_pb2.StartPasskeyLoginResponse()

    @staticmethod
    def _passkey_credential_id(credential_json: str) -> str | None:
        try:
            raw = json.loads(credential_json)
            value = raw.get("rawId") or raw.get("id")
        except Exception:
            return None
        return value if isinstance(value, str) and value else None

    @staticmethod
    def _record_passkey_failure(db, user_id, ip_address) -> None:
        try:
            db.add(
                AuditLog(
                    action="login.passkey_failed",
                    user_id=user_id,
                    workspace_id=None,
                    target_type="user",
                    target_id=str(user_id) if user_id else None,
                    ip_address=ip_address,
                )
            )
            db.commit()
        except Exception as exc:
            db.rollback()
            logger.error(
                "Failed to write login.passkey_failed audit log: %s", type(exc).__name__
            )

    def _finish_passkey_login_db_sync(
        self,
        request: auth_pb2.FinishPasskeyLoginRequest,
        ip_address: str | None,
        user_agent: str | None,
    ):
        ip_address = _sanitize_ip(ip_address)
        try:
            consumed = webauthn_challenges.consume_any(
                request.challenge_id, self._LOGIN_PURPOSES
            )
        except webauthn_challenges.ChallengeStoreUnavailable:
            return None, AuthErrorCode.UNAVAILABLE
        if consumed is None:
            return None, AuthErrorCode.INVALID_CREDENTIALS
        purpose, data = consumed
        mfa_mode = purpose == "mfa"
        jti = data.get("jti") if mfa_mode else None

        if mfa_mode:
            if not isinstance(jti, str) or not jti:
                return None, AuthErrorCode.INVALID_CREDENTIALS
            if is_totp_locked(jti):
                return None, AuthErrorCode.RATE_LIMITED

        def _fail(db=None, user_id=None):
            if mfa_mode:
                try:
                    register_totp_failure(jti)
                except Exception:
                    logger.warning("Failed to register passkey failure counter")
            if db is not None:
                self._record_passkey_failure(db, user_id, ip_address)
            return None, AuthErrorCode.INVALID_CREDENTIALS

        with self.session_factory() as db:
            try:
                challenge = webauthn_service.base64url_to_bytes(data["challenge"])
                credential_id = self._passkey_credential_id(request.credential_json)
                if credential_id is None:
                    return _fail()
                credential = (
                    db.query(WebauthnCredential)
                    .filter(WebauthnCredential.credential_id == credential_id)
                    .first()
                )
                if credential is None:
                    return _fail()
                if mfa_mode and str(credential.user_id) != data.get("user_id"):
                    return _fail(db, credential.user_id)
                user = db.query(User).filter(User.id == credential.user_id).first()
                if user is None:
                    return _fail()
                try:
                    new_count = webauthn_service.verify_authentication(
                        request.credential_json,
                        challenge,
                        credential,
                        require_uv=not mfa_mode,
                    )
                except webauthn_service.WebauthnVerificationError:
                    return _fail(db, user.id)
                if (
                    self._account_check(user) is not None
                    or user.activation_status != UserActivationStatus.active
                ):
                    return _fail(db, user.id)
            except Exception as exc:
                db.rollback()
                logger.error(
                    "Unexpected error verifying a passkey login: %s", type(exc).__name__
                )
                return _fail()

            try:
                credential.sign_count = new_count
                credential.last_used_at = datetime.now(timezone.utc)
                (
                    access_token,
                    raw_refresh_token,
                    device_token,
                ) = self._create_session_tokens(
                    db, user, ip_address, user_agent, request.device_token
                )
                db.add(
                    AuditLog(
                        action="login.passkey_success",
                        user_id=user.id,
                        workspace_id=user.workspace_id,
                        target_type="user",
                        target_id=str(user.id),
                        ip_address=ip_address,
                    )
                )
                db.commit()
            except Exception as exc:
                db.rollback()
                logger.error(
                    "Database error during passkey login for user ID: %s (%s)",
                    user.id,
                    type(exc).__name__,
                )
                return None, AuthErrorCode.DB_ERROR
            return (
                access_token,
                raw_refresh_token,
                device_token,
            ), AuthErrorCode.SUCCESS

    async def FinishPasskeyLogin(
        self, request: auth_pb2.FinishPasskeyLoginRequest, context
    ) -> auth_pb2.FinishPasskeyLoginResponse:
        """Verifies a WebAuthn assertion and opens a session. Every
        verification failure is one generic UNAUTHENTICATED."""
        ip_address, user_agent = self._extract_client_metadata(context)
        try:
            result, code = await asyncio.to_thread(
                self._finish_passkey_login_db_sync, request, ip_address, user_agent
            )
        except Exception as exc:
            logger.error(
                "Unexpected error in FinishPasskeyLogin RPC: %s", type(exc).__name__
            )
            context.set_code(grpc.StatusCode.INTERNAL)
            context.set_details("Internal service error")
            return auth_pb2.FinishPasskeyLoginResponse()

        if code == AuthErrorCode.SUCCESS:
            access_token, refresh_token, device_token = result
            return auth_pb2.FinishPasskeyLoginResponse(
                access_token=access_token,
                refresh_token=refresh_token,
                device_token=device_token,
            )
        if code == AuthErrorCode.RATE_LIMITED:
            context.set_code(grpc.StatusCode.RESOURCE_EXHAUSTED)
            context.set_details("Too many attempts")
        elif code == AuthErrorCode.UNAVAILABLE:
            context.set_code(grpc.StatusCode.UNAVAILABLE)
            context.set_details("Passkeys are temporarily unavailable")
        elif code == AuthErrorCode.DB_ERROR:
            context.set_code(grpc.StatusCode.INTERNAL)
            context.set_details("Internal authentication error")
        else:
            context.set_code(grpc.StatusCode.UNAUTHENTICATED)
            context.set_details("Passkey authentication failed")
        return auth_pb2.FinishPasskeyLoginResponse()

    def _verify_totp_login_db_sync(
        self,
        request: auth_pb2.VerifyTotpLoginRequest,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ):
        ip_address = _sanitize_ip(ip_address)
        try:
            payload = jwt.decode(request.mfa_token, JWT_SECRET, algorithms=["HS256"])
        except jwt.PyJWTError:
            return None, AuthErrorCode.INVALID_TOKEN

        if payload.get("typ") != "mfa_challenge":
            return None, AuthErrorCode.INVALID_TOKEN

        jti = payload["jti"]
        if is_totp_locked(jti):
            return None, AuthErrorCode.RATE_LIMITED

        try:
            user_uuid = uuid.UUID(payload["sub"])
        except (ValueError, TypeError, KeyError):
            return None, AuthErrorCode.INVALID_TOKEN

        with self.session_factory() as db:
            user = db.query(User).filter(User.id == user_uuid).first()
            if not user:
                return None, AuthErrorCode.INVALID_TOKEN
            # Deactivated since the first factor: answer like a bad MFA token
            # (no leak) and verify no code, so no TOTP failure is counted.
            if (
                not user.is_active
                or user.activation_status != UserActivationStatus.active
            ):
                return None, AuthErrorCode.INVALID_TOKEN

            submitted = request.code or ""
            used_recovery_code = False
            if _is_totp_code_format(submitted):
                # A passkey-only account has no TOTP secret: nothing to verify.
                verified = bool(
                    user.totp_secret_encrypted
                    and verify_and_consume_totp_code(user, submitted)
                )
            else:
                # Not a 6-digit value: treat as a recovery code. Never logged.
                try:
                    verified = bool(
                        submitted.strip()
                        and recovery_codes.consume_code(db, user.id, submitted)
                    )
                except Exception:
                    db.rollback()
                    verified = False
                used_recovery_code = verified

            if not verified:
                try:
                    register_totp_failure(jti)
                except Exception:
                    logger.warning("Failed to register TOTP failure for jti %s", jti)
                try:
                    db.add(
                        AuditLog(
                            action="login.totp_failed",
                            user_id=user.id,
                            workspace_id=None,
                            target_type="user",
                            target_id=str(user.id),
                            ip_address=ip_address,
                        )
                    )
                    db.commit()
                except Exception:
                    db.rollback()
                    logger.exception("Failed to write login.totp_failed audit log")
                return None, AuthErrorCode.INVALID_CREDENTIALS

            try:
                (
                    access_token,
                    raw_refresh_token,
                    device_token,
                ) = self._create_session_tokens(
                    db, user, ip_address, user_agent, request.device_token
                )
                db.add(
                    AuditLog(
                        action="login.success",
                        user_id=user.id,
                        workspace_id=user.workspace_id,
                        target_type="user",
                        target_id=str(user.id),
                        ip_address=ip_address,
                    )
                )
                if used_recovery_code:
                    db.add(
                        AuditLog(
                            action="login.recovery_code_used",
                            user_id=user.id,
                            workspace_id=user.workspace_id,
                            target_type="user",
                            target_id=str(user.id),
                            ip_address=ip_address,
                        )
                    )
                db.commit()
            except Exception:
                db.rollback()
                logger.exception(
                    f"Database error during TOTP login for user ID: {user.id}"
                )
                return None, AuthErrorCode.DB_ERROR

            return (
                access_token,
                raw_refresh_token,
                device_token,
            ), AuthErrorCode.SUCCESS

    async def VerifyTotpLogin(
        self, request: auth_pb2.VerifyTotpLoginRequest, context
    ) -> auth_pb2.VerifyTotpLoginResponse:
        """Exchanges an mfa_token + TOTP code for the final login tokens."""
        ip_address, user_agent = self._extract_client_metadata(context)
        try:
            result, code = await asyncio.to_thread(
                self._verify_totp_login_db_sync, request, ip_address, user_agent
            )
        except Exception:
            logger.exception("Unexpected error in VerifyTotpLogin RPC")
            context.set_code(grpc.StatusCode.INTERNAL)
            context.set_details("Internal service error")
            return auth_pb2.VerifyTotpLoginResponse()

        if code != AuthErrorCode.SUCCESS:
            if code == AuthErrorCode.INVALID_TOKEN:
                context.set_code(grpc.StatusCode.UNAUTHENTICATED)
                context.set_details("Invalid or expired MFA token")
            elif code == AuthErrorCode.RATE_LIMITED:
                context.set_code(grpc.StatusCode.RESOURCE_EXHAUSTED)
                context.set_details("Too many TOTP attempts")
            elif code == AuthErrorCode.INVALID_CREDENTIALS:
                context.set_code(grpc.StatusCode.UNAUTHENTICATED)
                context.set_details("Invalid TOTP code")
            else:
                context.set_code(grpc.StatusCode.INTERNAL)
                context.set_details("Internal authentication error")
            return auth_pb2.VerifyTotpLoginResponse()

        access_token, refresh_token, device_token = result
        return auth_pb2.VerifyTotpLoginResponse(
            access_token=access_token,
            refresh_token=refresh_token,
            device_token=device_token,
        )

    # ------------------------------------------------------------------
    # Session management
    # ------------------------------------------------------------------

    @staticmethod
    def _revoke_one_session(
        db,
        session,
        reason: str,
        audit_action: str = "session.revoked",
        workspace_id=None,
    ) -> None:
        """Revoke a single UserSession: DB row, its refresh tokens, Redis, audit.

        Redis failure policy: the DB row (plus revoked refresh tokens) is the
        source of truth and already prevents the session from refreshing.
        `mark_session_revoked` only adds immediate access-token rejection and
        raises when Redis is down, so a failure is logged and swallowed rather
        than aborting the batch - otherwise a Redis outage would leave a user
        unable to revoke *any* session and a partial batch half-applied. The
        access token then simply expires on its normal short TTL.
        """
        session.revoked_at = datetime.now(timezone.utc)
        session.revoke_reason = reason
        db.query(RefreshToken).filter(
            RefreshToken.session_id == session.id,
            RefreshToken.revoked.is_(False),
        ).update({RefreshToken.revoked: True}, synchronize_session=False)
        try:
            mark_session_revoked(str(session.id))
        except Exception:
            logger.exception(
                "Failed to mark session %s revoked in Redis; DB revocation kept",
                session.id,
            )
        if workspace_id is None:
            owner = getattr(session, "user", None)
            workspace_id = owner.workspace_id if owner is not None else None
        db.add(
            AuditLog(
                user_id=session.user_id,
                workspace_id=workspace_id,
                action=audit_action,
                target_type="session",
                target_id=str(session.id),
                details={"reason": reason},
            )
        )

    def _revoke_sessions_sync(
        self, db, user_id: str, except_session_id: str | None, reason: str
    ) -> int:
        """Revoke all non-revoked sessions of `user_id` except `except_session_id`.

        Does not commit; the caller owns the transaction. Returns the count.
        """
        conditions = [
            UserSession.user_id == uuid.UUID(str(user_id)),
            UserSession.revoked_at.is_(None),
        ]
        if except_session_id:
            conditions.append(UserSession.id != uuid.UUID(str(except_session_id)))
        sessions = db.query(UserSession).filter(*conditions).all()
        for session in sessions:
            self._revoke_one_session(db, session, reason)
        return len(sessions)

    def _list_sessions_db_sync(self, user_id: str, current_session_id: str | None):
        with self.session_factory() as db:
            sessions = (
                db.query(UserSession)
                .filter(
                    UserSession.user_id == user_id,
                    UserSession.revoked_at.is_(None),
                    # Past the refresh-token lifetime the session can never be used.
                    UserSession.created_at
                    > datetime.now(timezone.utc) - REFRESH_TOKEN_TTL,
                )
                .order_by(UserSession.last_active_at.desc())
                .all()
            )
            return [
                {
                    "id": str(s.id),
                    "device_name": s.device_name or "",
                    "browser": s.browser or "",
                    "os": s.os or "",
                    "ip_address": s.ip_address or "",
                    "country": s.country or "",
                    "city": s.city or "",
                    "created_at": s.created_at.isoformat() if s.created_at else "",
                    "last_active_at": (
                        s.last_active_at.isoformat() if s.last_active_at else ""
                    ),
                    "is_current": str(s.id) == current_session_id,
                }
                for s in sessions
            ]

    @with_identity(verified_only=True)
    async def ListSessions(
        self, request, context, identity
    ) -> auth_pb2.ListSessionsResponse:
        rows = await asyncio.to_thread(
            self._list_sessions_db_sync,
            identity["user_id"],
            identity.get("session_id"),
        )
        return auth_pb2.ListSessionsResponse(
            sessions=[auth_pb2.SessionInfo(**row) for row in rows]
        )

    def _list_my_activity_db_sync(
        self, user_id: str, limit: int, offset: int
    ) -> tuple[list[AuditLog], int]:
        try:
            uid = uuid.UUID(str(user_id))
        except (ValueError, AttributeError, TypeError):
            return [], 0
        with self.session_factory() as db:
            query = db.query(AuditLog).filter(
                or_(
                    AuditLog.user_id == uid,
                    and_(
                        AuditLog.target_type == "user",
                        AuditLog.target_id == str(uid),
                        AuditLog.action == "security.reset_by_owner",
                    ),
                ),
                or_(
                    *[
                        AuditLog.action.startswith(p, autoescape=True)
                        for p in ACTIVITY_ACTION_PREFIXES
                    ]
                ),
            )
            total = query.count()
            rows = (
                query.order_by(AuditLog.timestamp.desc())
                .limit(limit)
                .offset(offset)
                .all()
            )
            return rows, total

    @with_identity(verified_only=True)
    async def ListMyActivity(
        self, request: auth_pb2.ListMyActivityRequest, context, identity
    ) -> auth_pb2.ListMyActivityResponse:
        limit = request.limit if request.limit > 0 else ACTIVITY_DEFAULT_LIMIT
        limit = min(limit, ACTIVITY_MAX_LIMIT)
        offset = max(request.offset, 0)
        user_id = identity["user_id"]
        rows, total = await asyncio.to_thread(
            self._list_my_activity_db_sync, user_id, limit, offset
        )
        entries = []
        caller = str(uuid.UUID(str(user_id)))
        for row in rows:
            actor_is_me = str(row.user_id) == caller
            entry = auth_pb2.ActivityEntry(
                id=str(row.id),
                action=row.action,
                # Another user's IP is never shown (reset target vs. owner).
                ip_address=(row.ip_address or "") if actor_is_me else "",
                actor_is_me=actor_is_me,
            )
            if row.timestamp:
                entry.timestamp.FromDatetime(row.timestamp)
            entries.append(entry)
        return auth_pb2.ListMyActivityResponse(entries=entries, total=total)

    def _revoke_session_db_sync(self, user_id: str, session_id: str) -> AuthErrorCode:
        try:
            session_uuid = uuid.UUID(session_id)
        except (ValueError, AttributeError, TypeError):
            return AuthErrorCode.INVALID_INPUT
        with self.session_factory() as db:
            session = db.get(UserSession, session_uuid)
            # Unknown and foreign sessions are indistinguishable to the caller.
            if session is None or str(session.user_id) != str(user_id):
                return AuthErrorCode.FORBIDDEN
            if session.revoked_at is not None:
                return AuthErrorCode.SUCCESS  # idempotent
            try:
                self._revoke_one_session(db, session, "user_revoke")
                db.commit()
            except Exception:
                db.rollback()
                logger.exception("Failed to revoke session %s", session_id)
                return AuthErrorCode.DB_ERROR
            return AuthErrorCode.SUCCESS

    @with_identity(verified_only=True)
    async def RevokeSession(
        self, request: auth_pb2.RevokeSessionRequest, context, identity
    ) -> auth_pb2.RevokeSessionResponse:
        code = await asyncio.to_thread(
            self._revoke_session_db_sync, identity["user_id"], request.session_id
        )
        if code == AuthErrorCode.SUCCESS:
            return auth_pb2.RevokeSessionResponse(success=True)
        if code == AuthErrorCode.INVALID_INPUT:
            context.set_code(grpc.StatusCode.INVALID_ARGUMENT)
        elif code == AuthErrorCode.FORBIDDEN:
            context.set_code(grpc.StatusCode.PERMISSION_DENIED)
        else:
            context.set_code(grpc.StatusCode.INTERNAL)
        return auth_pb2.RevokeSessionResponse(success=False)

    def _revoke_other_sessions_db_sync(self, user_id: str, current_session_id):
        with self.session_factory() as db:
            try:
                count = self._revoke_sessions_sync(
                    db, user_id, current_session_id, "user_revoke_others"
                )
                db.commit()
                return count, AuthErrorCode.SUCCESS
            except Exception:
                db.rollback()
                logger.exception("Failed to revoke other sessions for %s", user_id)
                return 0, AuthErrorCode.DB_ERROR

    @with_identity(verified_only=True)
    async def RevokeOtherSessions(
        self, request, context, identity
    ) -> auth_pb2.RevokeOtherSessionsResponse:
        count, code = await asyncio.to_thread(
            self._revoke_other_sessions_db_sync,
            identity["user_id"],
            identity.get("session_id"),
        )
        if code != AuthErrorCode.SUCCESS:
            context.set_code(grpc.StatusCode.INTERNAL)
            return auth_pb2.RevokeOtherSessionsResponse()
        return auth_pb2.RevokeOtherSessionsResponse(revoked_count=count)
