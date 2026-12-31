# ruff: noqa: F811  (pytest fixtures imported from test_security_alerts)
from datetime import datetime, timedelta, timezone

import pytest
from unittest.mock import patch
from sqlalchemy.exc import OperationalError

import aegis.v2.auth_pb2 as auth_pb2
from models.audit_log import AuditLog
from models.trusted_device import TrustedDevice
from utils.token_utils import hash_token

from test_passkey_login import _enroll, _mfa_token, _start
from test_passkeys_service import _challenge_of, _make_user, _seed_codes
from test_security_alerts import (  # noqa: F401  (fixtures)
    CHROME_WIN,
    FIREFOX_LINUX,
    _mail,
    _new_device_mails,
    _redis,
    _seed_session,
    _totp_code,
    _ua_ctx,
    service,
)


async def _login(service, user, token="", ua=CHROME_WIN):
    resp = await service.Login(
        auth_pb2.LoginRequest(email=user.email, password="pw", device_token=token),
        _ua_ctx(ua),
    )
    return resp


def _devices(service, user=None):
    with service.session_factory() as db:
        q = db.query(TrustedDevice)
        if user is not None:
            q = q.filter(TrustedDevice.user_id == user.id)
        return q.all()


@pytest.mark.asyncio
async def test_first_session_no_alert_but_token_issued(service):
    user, _ = _make_user(service)
    resp = await _login(service, user)
    assert resp.device_token.startswith("aegis_dev_")
    assert _mail(service).sent == []
    rows = _devices(service, user)
    assert len(rows) == 1
    assert rows[0].token_hash == hash_token(resp.device_token)


@pytest.mark.asyncio
async def test_only_hash_is_stored(service):
    user, _ = _make_user(service)
    resp = await _login(service, user)
    assert resp.device_token not in {d.token_hash for d in _devices(service)}


@pytest.mark.asyncio
async def test_known_token_no_alert_same_token_and_last_seen_updated(service):
    user, _ = _make_user(service)
    first = await _login(service, user)
    with service.session_factory() as db:
        d = db.query(TrustedDevice).one()
        d.last_seen_at = datetime.now(timezone.utc) - timedelta(days=3)
        old = d.last_seen_at
        db.commit()
    # Different browser/OS: the token alone decides.
    resp = await _login(service, user, first.device_token, ua=FIREFOX_LINUX)
    assert resp.device_token == first.device_token
    assert _mail(service).sent == []
    rows = _devices(service, user)
    assert len(rows) == 1
    seen = rows[0].last_seen_at
    seen = seen if seen.tzinfo else seen.replace(tzinfo=timezone.utc)
    assert seen > old.replace(tzinfo=timezone.utc) + timedelta(days=2)


@pytest.mark.asyncio
async def test_absent_token_alerts_and_issues_new_token(service):
    user, _ = _make_user(service)
    first = await _login(service, user)
    resp = await _login(service, user)  # same UA, no token
    assert len(_new_device_mails(service)) == 1
    assert resp.device_token.startswith("aegis_dev_")
    assert resp.device_token != first.device_token
    assert len(_devices(service, user)) == 2


@pytest.mark.asyncio
async def test_unknown_token_alerts(service):
    user, _ = _make_user(service)
    await _login(service, user)
    resp = await _login(service, user, "aegis_dev_unknown")
    assert len(_new_device_mails(service)) == 1
    assert resp.device_token not in ("", "aegis_dev_unknown")


@pytest.mark.asyncio
async def test_other_users_token_alerts_and_is_not_reused(service):
    a, _ = _make_user(service)
    b, _ = _make_user(service)
    ta = (await _login(service, a)).device_token
    await _login(service, b)
    resp = await _login(service, b, ta)
    assert len(_new_device_mails(service)) == 1
    assert resp.device_token != ta
    assert len(_devices(service, a)) == 1


@pytest.mark.asyncio
async def test_token_never_skips_password(service):
    user, _ = _make_user(service)
    tok = (await _login(service, user)).device_token
    ctx = _ua_ctx()
    resp = await service.Login(
        auth_pb2.LoginRequest(email=user.email, password="bad", device_token=tok), ctx
    )
    assert resp.access_token == "" and resp.device_token == ""


@pytest.mark.asyncio
async def test_mfa_step_issues_nothing_and_token_does_not_skip_it(service):
    user, _ = _make_user(service, totp=True)
    _seed_session(service, user)
    resp = await service.Login(
        auth_pb2.LoginRequest(email=user.email, password="pw", device_token="x"),
        _ua_ctx(),
    )
    assert resp.requires_totp is True
    assert resp.access_token == "" and resp.device_token == ""
    assert _devices(service, user) == []


@pytest.mark.asyncio
async def test_21st_device_evicts_oldest(service):
    user, _ = _make_user(service)
    _seed_session(service, user)
    base = datetime.now(timezone.utc) - timedelta(days=100)
    with service.session_factory() as db:
        for i in range(20):
            db.add(
                TrustedDevice(
                    user_id=user.id,
                    token_hash=f"h{i}",
                    last_seen_at=base + timedelta(minutes=i),
                )
            )
        db.commit()
    resp = await _login(service, user)
    hashes = {d.token_hash for d in _devices(service, user)}
    assert len(hashes) == 20
    assert "h0" not in hashes and "h1" in hashes
    assert hash_token(resp.device_token) in hashes


@pytest.mark.asyncio
async def test_totp_and_recovery_login_return_device_token(service):
    user, secret = _make_user(service, totp=True)
    resp = await service.VerifyTotpLogin(
        auth_pb2.VerifyTotpLoginRequest(
            mfa_token=_mfa_token(user), code=_totp_code(secret)
        ),
        _ua_ctx(),
    )
    assert resp.device_token.startswith("aegis_dev_")
    # known token on a recovery-code login: no alert, same token
    codes = _seed_codes(service, user)
    resp2 = await service.VerifyTotpLogin(
        auth_pb2.VerifyTotpLoginRequest(
            mfa_token=_mfa_token(user),
            code=codes[0],
            device_token=resp.device_token,
        ),
        _ua_ctx(FIREFOX_LINUX),
    )
    assert resp2.access_token and resp2.device_token == resp.device_token
    assert _mail(service).sent == []


@pytest.mark.asyncio
async def test_passkey_login_returns_and_accepts_device_token(service):
    user, _ = _make_user(service)
    authn = await _enroll(service, user)
    _mail(service).sent.clear()  # enrolment sends its own notice

    async def finish(token):
        start, _ = await _start(service)
        cred = authn.authenticate(_challenge_of(start.options_json))
        return await service.FinishPasskeyLogin(
            auth_pb2.FinishPasskeyLoginRequest(
                challenge_id=start.challenge_id,
                credential_json=cred,
                device_token=token,
            ),
            _ua_ctx(),
        )

    first = await finish("")
    assert first.access_token and first.device_token.startswith("aegis_dev_")
    again = await finish(first.device_token)
    assert again.device_token == first.device_token
    assert _mail(service).sent == []
    third = await finish("")
    assert len(_new_device_mails(service)) == 1
    assert third.device_token != first.device_token


async def _register(service, email="new@example.com", ua=CHROME_WIN):
    return await service.Register(
        auth_pb2.RegisterRequest(
            email=email, password="strong-password-123", name="New"
        ),
        _ua_ctx(ua),
    )


@pytest.mark.asyncio
async def test_register_creates_no_trusted_device(service):
    resp = await _register(service)
    assert resp.access_token
    assert _devices(service) == []


@pytest.mark.asyncio
async def test_signup_then_first_login_no_alert_then_other_browser_alerts(service):
    await _register(service)
    login = await service.Login(
        auth_pb2.LoginRequest(email="new@example.com", password="strong-password-123"),
        _ua_ctx(),
    )
    assert login.access_token and login.device_token.startswith("aegis_dev_")
    assert _mail(service).sent == []
    other = await service.Login(
        auth_pb2.LoginRequest(email="new@example.com", password="strong-password-123"),
        _ua_ctx(FIREFOX_LINUX),
    )
    assert other.access_token
    assert len(_new_device_mails(service)) == 1


@pytest.mark.asyncio
async def test_alert_after_wipe_even_though_user_logged_in_before(service):
    user, _ = _make_user(service)
    first = await _login(service, user)
    with service.session_factory() as db:
        from sqlalchemy import delete

        db.execute(delete(TrustedDevice))  # what a recovery/reset does
        db.commit()
    await _login(service, user, first.device_token)
    assert len(_new_device_mails(service)) == 1


@pytest.mark.asyncio
async def test_existing_user_without_devices_alerts_once_after_rollout(service):
    user, _ = _make_user(service)
    _seed_session(service, user)
    resp = await _login(service, user)
    assert len(_new_device_mails(service)) == 1
    await _login(service, user, resp.device_token)
    assert len(_new_device_mails(service)) == 1


@pytest.mark.asyncio
async def test_overlong_token_is_unknown_not_an_error(service):
    user, _ = _make_user(service)
    await _login(service, user)
    resp = await _login(service, user, "a" * 5000)
    assert resp.access_token and resp.device_token.startswith("aegis_dev_")
    assert len(_new_device_mails(service)) == 1


@pytest.mark.asyncio
async def test_device_row_failure_never_breaks_login(service, caplog):
    user, _ = _make_user(service)
    _seed_session(service, user)
    boom = OperationalError("INSERT secret-sql", {}, Exception("db down"))
    with patch("grpc_services.auth.TrustedDevice", side_effect=boom):
        resp = await _login(service, user)
    assert resp.access_token and resp.device_token == ""
    assert "secret-sql" not in caplog.text
    assert len(_new_device_mails(service)) == 1
    assert "login.success" in {
        a.action for a in service.session_factory().query(AuditLog).all()
    }
