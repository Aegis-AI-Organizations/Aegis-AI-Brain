from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pyotp
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import aegis.v2.auth_pb2 as auth_pb2
from grpc_services.auth import AuthService
from models import Base
from models.audit_log import AuditLog
from models.password_reset_token import PasswordResetToken
from models.user import User
from models.trusted_device import TrustedDevice
from models.user_session import UserSession
from models.webauthn_credential import WebauthnCredential
from utils.auth_utils import hash_password
from utils.token_utils import generate_opaque_token, hash_token

from test_passkey_login import (
    _enroll,
    _mfa_token,
    _start,
)
from test_passkeys_service import (
    _add_credential,
    _call,
    _challenge_of,
    _make_user,
    _register,
    _seed_codes,
    _status,
)

CHROME_WIN = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0 Safari/537.36"
)
FIREFOX_LINUX = "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0"
IP = "203.0.113.7"


class _Inline:
    """Executor stand-in: runs alert jobs synchronously."""

    def submit(self, fn, *args, **kwargs):
        fn(*args, **kwargs)


class _FakeEmail:
    def __init__(self, session_factory):
        self.sent = []
        self.fail = False
        self._sf = session_factory
        self.actions_at_send = []

    def send_email(self, to, subject, html, text):
        # Record what the DB looked like when the mail went out.
        with self._sf() as db:
            self.actions_at_send.append({a.action for a in db.query(AuditLog).all()})
        if self.fail:
            raise RuntimeError("smtp down")
        self.sent.append((to, subject, html, text))

    @property
    def titles(self):
        return [s[1] for s in self.sent]


class _FakeRedis:
    def __init__(self):
        self.data = {}

    def set(self, key, value, ex=None, nx=False):
        if nx and key in self.data:
            return None
        self.data[key] = value
        return True

    def get(self, key):
        v = self.data.get(key)
        return None if v is None else str(v)

    def incr(self, key):
        self.data[key] = int(self.data.get(key, 0)) + 1
        return self.data[key]

    def expire(self, key, ttl):
        return True

    def getdel(self, key):
        return self.data.pop(key, None)

    def delete(self, key):
        self.data.pop(key, None)


@pytest.fixture(autouse=True)
def _redis():
    fake = _FakeRedis()
    with (
        patch("services.totp_rate_limit._redis_client", return_value=fake),
        patch("grpc_services.auth.mark_session_revoked"),
    ):
        yield fake


@pytest.fixture
def service():
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    svc = AuthService()
    svc._session_factory = sessionmaker(engine, expire_on_commit=False)
    svc.email_service = _FakeEmail(svc._session_factory)
    svc._alert_executor = _Inline()
    yield svc
    engine.dispose()


def _mail(service):
    return service.email_service


def _ua_ctx(ua=CHROME_WIN, ip=IP):
    ctx = MagicMock()
    ctx.invocation_metadata.return_value = (
        ("client-ip", ip),
        ("client-user-agent", ua),
    )
    return ctx


def _seed_session(service, user, browser="Firefox", os="Linux"):
    with service.session_factory() as db:
        db.add(UserSession(user_id=user.id, browser=browser, os=os))
        # An earlier real login: this is what makes it not the first-ever one.
        db.add(
            AuditLog(
                user_id=user.id,
                workspace_id=user.workspace_id,
                action="login.success",
                target_type="user",
                target_id=str(user.id),
            )
        )
        db.commit()


def _actions(service):
    with service.session_factory() as db:
        return [a.action for a in db.query(AuditLog).all()]


def _totp_code(secret):
    return pyotp.TOTP(secret).at(datetime.now(timezone.utc) + timedelta(seconds=30))


# ---- Password change ---------------------------------------------------------


async def _update_password(service, user, old="pw"):
    return await _call(
        service,
        user,
        "UpdatePassword",
        auth_pb2.UpdatePasswordRequest(old_password=old, new_password="new-pw-123456"),
    )


@pytest.mark.asyncio
async def test_password_changed_alert(service):
    user, _ = _make_user(service)
    resp, _ = await _update_password(service, user)
    assert resp.success is True
    assert _mail(service).titles == ["Mot de passe modifié"]
    assert _mail(service).sent[0][0] == user.email
    assert "password.changed" in _mail(service).actions_at_send[0]


@pytest.mark.asyncio
async def test_password_changed_wrong_old_password_no_alert(service):
    user, _ = _make_user(service)
    resp, ctx = await _update_password(service, user, old="bad")
    assert resp.success is False
    assert _mail(service).sent == []


@pytest.mark.asyncio
async def test_password_email_failure_does_not_fail_or_undo_action(service):
    user, _ = _make_user(service)
    _mail(service).fail = True
    resp, ctx = await _update_password(service, user)
    assert resp.success is True and _status(ctx) is None
    assert "password.changed" in _actions(service)


# ---- Password reset by email -------------------------------------------------


def _reset_token(service, user):
    token = generate_opaque_token()
    with service.session_factory() as db:
        db.add(
            PasswordResetToken(
                user_id=user.id,
                token_hash=hash_token(token),
                expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
            )
        )
        db.commit()
    return token


async def _reset(service, token):
    ctx = MagicMock()
    resp = await service.ResetPassword(
        auth_pb2.ResetPasswordRequest(token=token, new_password="new-pw-123456"), ctx
    )
    return resp, ctx


@pytest.mark.asyncio
async def test_reset_by_email_alert_and_audit_row(service):
    user, _ = _make_user(service)
    resp, _ = await _reset(service, _reset_token(service, user))
    assert resp.success is True
    assert _mail(service).titles == ["Mot de passe modifié"]
    assert "password.reset_by_email" in _actions(service)
    assert "password.reset_by_email" in _mail(service).actions_at_send[0]
    with service.session_factory() as db:
        row = (
            db.query(AuditLog)
            .filter(AuditLog.action == "password.reset_by_email")
            .one()
        )
        assert row.user_id == user.id and row.target_id == str(user.id)


@pytest.mark.asyncio
async def test_reset_by_email_deletes_only_the_users_trusted_devices(service):
    user, _ = _make_user(service)
    other, _ = _make_user(service)
    with service.session_factory() as db:
        db.add(TrustedDevice(user_id=user.id, token_hash="u1"))
        db.add(TrustedDevice(user_id=other.id, token_hash="x1"))
        db.commit()
    resp, _ = await _reset(service, "invalid-token")
    assert resp.success is False
    with service.session_factory() as db:
        assert db.query(TrustedDevice).count() == 2
    resp, _ = await _reset(service, _reset_token(service, user))
    assert resp.success is True
    with service.session_factory() as db:
        assert db.query(TrustedDevice).filter_by(user_id=user.id).count() == 0
        assert db.query(TrustedDevice).filter_by(user_id=other.id).count() == 1


@pytest.mark.asyncio
async def test_reset_invalid_token_no_alert(service):
    resp, _ = await _reset(service, "nope")
    assert resp.success is False
    assert _mail(service).sent == []


@pytest.mark.asyncio
async def test_reset_email_failure_does_not_fail_or_undo_action(service):
    user, _ = _make_user(service)
    _mail(service).fail = True
    resp, ctx = await _reset(service, _reset_token(service, user))
    assert resp.success is True
    assert "password.reset_by_email" in _actions(service)
    with service.session_factory() as db:
        assert db.get(User, user.id).password_hash != hash_password("pw")


# ---- TOTP enable / disable ---------------------------------------------------


async def _enable_totp(service, user):
    start, _ = await _call(
        service, user, "StartTotpEnrollment", auth_pb2.StartTotpEnrollmentRequest()
    )
    return await _call(
        service,
        user,
        "ConfirmTotpEnrollment",
        auth_pb2.ConfirmTotpEnrollmentRequest(code=_totp_code(start.secret)),
    )


@pytest.mark.asyncio
async def test_totp_enabled_alert(service):
    user, _ = _make_user(service)
    resp, _ = await _enable_totp(service, user)
    assert resp.success is True
    assert _mail(service).titles == ["Authentification à deux facteurs activée"]
    assert "totp.enabled" in _mail(service).actions_at_send[0]


@pytest.mark.asyncio
async def test_totp_enabled_wrong_code_no_alert(service):
    user, _ = _make_user(service)
    await _call(
        service, user, "StartTotpEnrollment", auth_pb2.StartTotpEnrollmentRequest()
    )
    resp, _ = await _call(
        service,
        user,
        "ConfirmTotpEnrollment",
        auth_pb2.ConfirmTotpEnrollmentRequest(code="000000"),
    )
    assert resp.success is False
    assert _mail(service).sent == []


@pytest.mark.asyncio
async def test_totp_enable_email_failure_does_not_fail_or_undo_action(service):
    user, _ = _make_user(service)
    _mail(service).fail = True
    resp, ctx = await _enable_totp(service, user)
    assert resp.success is True and len(resp.recovery_codes) == 10
    assert "totp.enabled" in _actions(service)


async def _disable(service, user, secret, code=None):
    return await _call(
        service,
        user,
        "DisableTotp",
        auth_pb2.DisableTotpRequest(password="pw", code=code or _totp_code(secret)),
    )


@pytest.mark.asyncio
async def test_totp_disabled_alert(service):
    user, secret = _make_user(service, totp=True)
    resp, _ = await _disable(service, user, secret)
    assert resp.success is True
    assert _mail(service).titles == ["Authentification à deux facteurs désactivée"]
    assert "totp.disabled" in _mail(service).actions_at_send[0]


@pytest.mark.asyncio
async def test_totp_disabled_wrong_code_no_alert(service):
    user, secret = _make_user(service, totp=True)
    resp, _ = await _disable(service, user, secret, code="000000")
    assert resp.success is False
    assert _mail(service).sent == []


@pytest.mark.asyncio
async def test_totp_disable_email_failure_does_not_fail_or_undo_action(service):
    user, secret = _make_user(service, totp=True)
    _mail(service).fail = True
    resp, ctx = await _disable(service, user, secret)
    assert resp.success is True
    assert "totp.disabled" in _actions(service)
    with service.session_factory() as db:
        assert db.get(User, user.id).totp_enabled_at is None


# ---- Recovery codes ----------------------------------------------------------


async def _regen(service, user, secret, password="pw", code=None):
    return await _call(
        service,
        user,
        "RegenerateRecoveryCodes",
        auth_pb2.RegenerateRecoveryCodesRequest(
            password=password, code=code or _totp_code(secret)
        ),
    )


@pytest.mark.asyncio
async def test_recovery_regenerated_alert_has_no_codes(service):
    user, secret = _make_user(service, totp=True)
    resp, _ = await _regen(service, user, secret)
    assert len(resp.recovery_codes) == 10
    assert _mail(service).titles == ["Codes de secours régénérés"]
    _, _, html, text = _mail(service).sent[0]
    for code in resp.recovery_codes:
        assert code not in html and code not in text


@pytest.mark.asyncio
async def test_recovery_regenerated_wrong_password_no_alert(service):
    user, secret = _make_user(service, totp=True)
    await _regen(service, user, secret, password="bad")
    assert _mail(service).sent == []


@pytest.mark.asyncio
async def test_recovery_email_failure_does_not_fail_or_undo_action(service):
    user, secret = _make_user(service, totp=True)
    _mail(service).fail = True
    resp, ctx = await _regen(service, user, secret)
    assert len(resp.recovery_codes) == 10 and _status(ctx) is None
    assert "totp.recovery_regenerated" in _actions(service)


# ---- Passkeys ----------------------------------------------------------------


@pytest.mark.asyncio
async def test_passkey_registered_alert_with_name(service):
    user, _ = _make_user(service)
    resp, ctx, _ = await _register(service, user, name="MacBook Touch ID")
    assert _status(ctx) is None
    assert _mail(service).titles == ["Passkey ajoutée"]
    _, _, html, text = _mail(service).sent[0]
    assert "MacBook Touch ID" in text and "MacBook Touch ID" in html
    assert "passkey.registered" in _mail(service).actions_at_send[0]


@pytest.mark.asyncio
async def test_passkey_registered_failure_no_alert(service):
    user, _ = _make_user(service)
    resp, ctx = await _call(
        service,
        user,
        "FinishPasskeyRegistration",
        auth_pb2.FinishPasskeyRegistrationRequest(credential_json="{}", name="x"),
    )
    assert _status(ctx) is not None
    assert _mail(service).sent == []


@pytest.mark.asyncio
async def test_passkey_register_email_failure_does_not_fail_or_undo_action(service):
    user, _ = _make_user(service)
    _mail(service).fail = True
    resp, ctx, _ = await _register(service, user)
    assert _status(ctx) is None and resp.passkey.id
    assert "passkey.registered" in _actions(service)


@pytest.mark.asyncio
async def test_passkey_deleted_alert_with_name(service):
    user, _ = _make_user(service)
    cid = _add_credential(service, user, name="YubiKey 5")
    resp, _ = await _call(
        service,
        user,
        "DeletePasskey",
        auth_pb2.DeletePasskeyRequest(id=str(cid), password="pw"),
    )
    assert resp.success is True
    assert _mail(service).titles == ["Passkey supprimée"]
    _, _, html, text = _mail(service).sent[0]
    assert "YubiKey 5" in text and "YubiKey 5" in html
    assert "passkey.deleted" in _mail(service).actions_at_send[0]


@pytest.mark.asyncio
async def test_passkey_deleted_wrong_password_no_alert(service):
    user, _ = _make_user(service)
    cid = _add_credential(service, user)
    resp, _ = await _call(
        service,
        user,
        "DeletePasskey",
        auth_pb2.DeletePasskeyRequest(id=str(cid), password="bad"),
    )
    assert resp.success is False
    assert _mail(service).sent == []


@pytest.mark.asyncio
async def test_passkey_delete_email_failure_does_not_fail_or_undo_action(service):
    user, _ = _make_user(service)
    cid = _add_credential(service, user)
    _mail(service).fail = True
    resp, ctx = await _call(
        service,
        user,
        "DeletePasskey",
        auth_pb2.DeletePasskeyRequest(id=str(cid), password="pw"),
    )
    assert resp.success is True and _status(ctx) is None
    with service.session_factory() as db:
        assert db.query(WebauthnCredential).count() == 0


# ---- New-device login --------------------------------------------------------


async def _login(service, user, ua=CHROME_WIN, ip=IP, device_token=""):
    ctx = _ua_ctx(ua, ip)
    resp = await service.Login(
        auth_pb2.LoginRequest(
            email=user.email, password="pw", device_token=device_token
        ),
        ctx,
    )
    return resp, ctx


def _new_device_mails(service):
    return [s for s in _mail(service).sent if s[1] == "Nouvelle connexion"]


@pytest.mark.asyncio
async def test_first_login_never_alerts(service):
    user, _ = _make_user(service)
    resp, _ = await _login(service, user)
    assert resp.access_token
    assert _mail(service).sent == []


@pytest.mark.asyncio
async def test_second_login_with_device_token_no_alert(service):
    user, _ = _make_user(service)
    first, _ = await _login(service, user)
    token = first.device_token
    await _login(service, user, device_token=token)
    await _login(service, user, ip="198.51.100.4", device_token=token)
    assert _mail(service).sent == []


@pytest.mark.asyncio
async def test_login_without_device_token_alerts_once_with_ip_and_browser(service):
    user, _ = _make_user(service)
    _seed_session(service, user)  # an earlier session, no trusted device
    resp, _ = await _login(service, user)
    assert resp.access_token
    mails = _new_device_mails(service)
    assert len(mails) == 1 and len(_mail(service).sent) == 1
    to, _, html, text = mails[0]
    assert to == user.email
    for needle in ("Chrome", "Windows", IP, "UTC"):
        assert needle in text and needle in html
    assert "login.success" in _mail(service).actions_at_send[0]
    # The same device again, with the issued token: known, no second alert.
    await _login(service, user, device_token=resp.device_token)
    assert len(_new_device_mails(service)) == 1


@pytest.mark.asyncio
async def test_new_device_email_failure_does_not_fail_login(service):
    user, _ = _make_user(service)
    _seed_session(service, user)
    _mail(service).fail = True
    resp, ctx = await _login(service, user)
    assert resp.access_token and _status(ctx) is None
    assert "login.success" in _actions(service)
    with service.session_factory() as db:
        assert db.query(UserSession).count() == 2


@pytest.mark.asyncio
async def test_alert_executor_failure_never_breaks_login(service):
    user, _ = _make_user(service)
    _seed_session(service, user)

    class _Broken:
        def submit(self, *a, **k):
            raise RuntimeError("pool shut down")

    service._alert_executor = _Broken()
    resp, ctx = await _login(service, user)
    assert resp.access_token and _status(ctx) is None


@pytest.mark.asyncio
async def test_failed_commit_sends_no_alert(service):
    user, _ = _make_user(service)
    _seed_session(service, user)
    with patch.object(AuthService, "_account_check", return_value=None), patch(
        "grpc_services.auth.AuditLog", side_effect=RuntimeError("boom")
    ):
        resp, _ = await _login(service, user)
    assert resp.access_token == ""
    assert _mail(service).sent == []


@pytest.mark.asyncio
async def test_login_paths_share_detection(service):
    # password-only
    pw_user, _ = _make_user(service)
    _seed_session(service, pw_user)
    await _login(service, pw_user)
    assert len(_new_device_mails(service)) == 1

    # totp
    totp_user, secret = _make_user(service, totp=True)
    _seed_session(service, totp_user)
    ctx = _ua_ctx()
    resp = await service.VerifyTotpLogin(
        auth_pb2.VerifyTotpLoginRequest(
            mfa_token=_mfa_token(totp_user), code=_totp_code(secret)
        ),
        ctx,
    )
    assert resp.access_token
    assert len(_new_device_mails(service)) == 2

    # recovery code
    rc_user, _ = _make_user(service, totp=True)
    codes = _seed_codes(service, rc_user)
    _seed_session(service, rc_user)
    resp = await service.VerifyTotpLogin(
        auth_pb2.VerifyTotpLoginRequest(mfa_token=_mfa_token(rc_user), code=codes[0]),
        _ua_ctx(),
    )
    assert resp.access_token
    assert len(_new_device_mails(service)) == 3

    # passkey (passwordless)
    pk_user, _ = _make_user(service)
    authn = await _enroll(service, pk_user)
    _seed_session(service, pk_user)
    start, sctx = await _start(service)
    cred = authn.authenticate(_challenge_of(start.options_json))
    pctx = _ua_ctx()
    resp = await service.FinishPasskeyLogin(
        auth_pb2.FinishPasskeyLoginRequest(
            challenge_id=start.challenge_id, credential_json=cred
        ),
        pctx,
    )
    assert resp.access_token, pctx.set_details.call_args
    assert len(_new_device_mails(service)) == 4


def test_alert_queue_is_bounded_and_drops_on_overflow(service):
    sent = []

    class _Held:
        def submit(self, fn, *args, **kwargs):
            sent.append((fn, args, kwargs))  # never runs: simulates a backlog

    service._alert_executor = _Held()
    for _ in range(500):
        service._queue_alert(to="a@b.com", user_name="U", title="T", lines=[])
    assert 0 < len(sent) < 500
    # Running a queued job frees a slot again.
    with patch("grpc_services.auth.send_security_alert_email"):
        sent[0][0](*sent[0][1], **sent[0][2])
    before = len(sent)
    service._queue_alert(to="a@b.com", user_name="U", title="T", lines=[])
    assert len(sent) == before + 1
