import json
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import grpc
import jwt
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import aegis.v2.auth_pb2 as auth_pb2
from config.config import JWT_SECRET
from grpc_services.auth import AuthService
from grpc_services.interceptors import AuthInterceptor
from models import Base
from models.user import User
from models.webauthn_credential import WebauthnCredential
from services import passkey_rate_limit, webauthn_challenges
from services.totp_rate_limit import totp_attempt_key

from test_passkeys_service import (
    _audit_actions,
    _challenge_of,
    _make_user,
    _register,
    _seed_codes,
)
from test_webauthn_service import SoftwareAuthenticator

IP = "203.0.113.7"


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


@pytest.fixture(autouse=True)
def _fake_redis():
    fake = _FakeRedis()
    with patch("services.totp_rate_limit._redis_client", return_value=fake):
        yield fake


@pytest.fixture
def service():
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    svc = AuthService()
    svc._session_factory = sessionmaker(engine, expire_on_commit=False)
    with patch.object(
        AuthService, "_create_session_tokens", return_value=("access", "refresh", "dev")
    ):
        yield svc
    engine.dispose()


def _ctx(ip=IP):
    ctx = MagicMock()
    ctx.invocation_metadata.return_value = (
        ("client-ip", ip),
        ("client-user-agent", "pytest"),
    )
    return ctx


def _code(ctx):
    return ctx.set_code.call_args.args[0] if ctx.set_code.called else None


def _details(ctx):
    return ctx.set_details.call_args.args[0] if ctx.set_details.called else None


def _mfa_token(user, jti=None, typ="mfa_challenge", minutes=2):
    return jwt.encode(
        {
            "sub": str(user.id),
            "typ": typ,
            "jti": jti or str(uuid.uuid4()),
            "exp": datetime.now(timezone.utc) + timedelta(minutes=minutes),
        },
        JWT_SECRET,
        algorithm="HS256",
    )


def _jti(token):
    return jwt.decode(token, JWT_SECRET, algorithms=["HS256"])["jti"]


async def _enroll(service, user):
    _, ctx, authn = await _register(service, user)
    assert _code(ctx) is None
    return authn


async def _start(service, mfa_token="", ip=IP):
    ctx = _ctx(ip)
    resp = await service.StartPasskeyLogin(
        auth_pb2.StartPasskeyLoginRequest(mfa_token=mfa_token), ctx
    )
    return resp, ctx


async def _finish(service, challenge_id, credential_json, ip=IP):
    ctx = _ctx(ip)
    resp = await service.FinishPasskeyLogin(
        auth_pb2.FinishPasskeyLoginRequest(
            challenge_id=challenge_id, credential_json=credential_json
        ),
        ctx,
    )
    return resp, ctx


async def _login_with(service, authn, mfa_token="", **kw):
    start, sctx = await _start(service, mfa_token)
    assert _code(sctx) is None, _code(sctx)
    cred = authn.authenticate(_challenge_of(start.options_json), **kw)
    return await _finish(service, start.challenge_id, cred)


def _set_active(service, user, active):
    with service.session_factory() as db:
        db.query(User).filter(User.id == user.id).update({"is_active": active})
        db.commit()


def _credential(service, user):
    with service.session_factory() as db:
        return (
            db.query(WebauthnCredential)
            .filter(WebauthnCredential.user_id == user.id)
            .one()
        )


def _assert_generic_failure(resp, ctx):
    assert resp.access_token == "" and resp.refresh_token == ""
    assert _code(ctx) == grpc.StatusCode.UNAUTHENTICATED
    return _details(ctx)


# ---- Login: mfa_methods ------------------------------------------------------


async def _plain_login(service, user):
    ctx = _ctx()
    resp = await service.Login(
        auth_pb2.LoginRequest(email=user.email, password="pw"), ctx
    )
    return resp, ctx


@pytest.mark.asyncio
async def test_login_passkey_only_issues_mfa_token_with_passkey_method(service):
    user, _ = _make_user(service)
    await _enroll(service, user)
    resp, ctx = await _plain_login(service, user)
    assert _code(ctx) is None
    assert resp.mfa_token != ""
    assert list(resp.mfa_methods) == ["passkey"]
    assert resp.requires_totp is False
    assert resp.access_token == ""


@pytest.mark.asyncio
async def test_login_totp_and_passkey_lists_both_methods(service):
    user, _ = _make_user(service, totp=True)
    await _enroll(service, user)
    resp, _ = await _plain_login(service, user)
    assert list(resp.mfa_methods) == ["totp", "passkey"]
    assert resp.requires_totp is True
    assert resp.mfa_token != ""


@pytest.mark.asyncio
async def test_login_totp_only_lists_totp(service):
    user, _ = _make_user(service, totp=True)
    resp, _ = await _plain_login(service, user)
    assert list(resp.mfa_methods) == ["totp"]
    assert resp.requires_totp is True


@pytest.mark.asyncio
async def test_login_without_second_factor_has_no_mfa(service):
    user, _ = _make_user(service)
    resp, _ = await _plain_login(service, user)
    assert resp.mfa_token == "" and list(resp.mfa_methods) == []
    assert resp.access_token == "access"


# ---- Passwordless ------------------------------------------------------------


@pytest.mark.asyncio
async def test_passwordless_success_creates_session_and_updates_credential(service):
    user, _ = _make_user(service)
    authn = await _enroll(service, user)
    start, sctx = await _start(service)
    assert _code(sctx) is None
    options = json.loads(start.options_json)
    assert not options.get("allowCredentials")
    assert options["userVerification"] == "required"
    cred = authn.authenticate(_challenge_of(start.options_json))
    resp, ctx = await _finish(service, start.challenge_id, cred)
    assert _code(ctx) is None
    assert (resp.access_token, resp.refresh_token) == ("access", "refresh")
    row = _credential(service, user)
    assert row.sign_count == 1 and row.last_used_at is not None
    assert "login.passkey_success" in _audit_actions(service)


@pytest.mark.asyncio
async def test_passwordless_requires_user_verification(service):
    user, _ = _make_user(service)
    authn = await _enroll(service, user)
    resp, ctx = await _login_with(service, authn, uv=False)
    _assert_generic_failure(resp, ctx)


@pytest.mark.asyncio
async def test_zero_counter_is_accepted(service):
    user, _ = _make_user(service)
    authn = await _enroll(service, user)
    resp, ctx = await _login_with(service, authn, counter=0)
    assert _code(ctx) is None and resp.access_token == "access"


@pytest.mark.asyncio
async def test_regressing_sign_count_is_rejected(service):
    user, _ = _make_user(service)
    authn = await _enroll(service, user)
    with service.session_factory() as db:
        db.query(WebauthnCredential).update({"sign_count": 5})
        db.commit()
    resp, ctx = await _login_with(service, authn, counter=3)
    _assert_generic_failure(resp, ctx)
    assert _credential(service, user).sign_count == 5


@pytest.mark.asyncio
async def test_replayed_challenge_is_rejected(service):
    user, _ = _make_user(service)
    authn = await _enroll(service, user)
    start, _ = await _start(service)
    cred = authn.authenticate(_challenge_of(start.options_json))
    first, _ = await _finish(service, start.challenge_id, cred)
    second, ctx = await _finish(service, start.challenge_id, cred)
    assert first.access_token == "access"
    _assert_generic_failure(second, ctx)


@pytest.mark.asyncio
async def test_expired_challenge_is_rejected(service, _fake_redis):
    user, _ = _make_user(service)
    authn = await _enroll(service, user)
    start, _ = await _start(service)
    cred = authn.authenticate(_challenge_of(start.options_json))
    _fake_redis.data.clear()  # simulates the TTL elapsing
    resp, ctx = await _finish(service, start.challenge_id, cred)
    _assert_generic_failure(resp, ctx)


@pytest.mark.asyncio
async def test_challenge_of_another_purpose_is_rejected(service):
    user, _ = _make_user(service)
    authn = await _enroll(service, user)
    options_json, challenge = __import__(
        "services.webauthn_service", fromlist=["x"]
    ).authentication_options(None, True)
    cid = webauthn_challenges.store("register", {"user_id": str(user.id)})
    cred = authn.authenticate(challenge)
    resp, ctx = await _finish(service, cid, cred)
    _assert_generic_failure(resp, ctx)


@pytest.mark.asyncio
async def test_unknown_credential_id_is_rejected(service):
    user, _ = _make_user(service)
    await _enroll(service, user)
    stranger = SoftwareAuthenticator()
    resp, ctx = await _login_with(service, stranger)
    _assert_generic_failure(resp, ctx)


@pytest.mark.asyncio
async def test_inactive_account_is_rejected_without_session(service):
    user, _ = _make_user(service)
    authn = await _enroll(service, user)
    _set_active(service, user, False)
    resp, ctx = await _login_with(service, authn)
    _assert_generic_failure(resp, ctx)
    assert "login.passkey_success" not in _audit_actions(service)


@pytest.mark.asyncio
async def test_garbage_credential_json_is_rejected_not_500(service):
    start, _ = await _start(service)
    for bad in ["", "not json", "[]", '{"id": 5}', "null"]:
        resp, ctx = await _finish(service, start.challenge_id, bad)
        _assert_generic_failure(resp, ctx)
    start, _ = await _start(service)
    resp, ctx = await _finish(service, start.challenge_id, "{}")
    _assert_generic_failure(resp, ctx)


@pytest.mark.asyncio
async def test_all_failures_share_one_message(service, _fake_redis):
    user, _ = _make_user(service)
    authn = await _enroll(service, user)
    messages = set()
    # unknown credential
    r, c = await _login_with(service, SoftwareAuthenticator())
    messages.add(_assert_generic_failure(r, c))
    # bad signature
    r, c = await _login_with(service, authn, tamper=True)
    messages.add(_assert_generic_failure(r, c))
    # inactive
    _set_active(service, user, False)
    r, c = await _login_with(service, authn)
    messages.add(_assert_generic_failure(r, c))
    # missing challenge
    r, c = await _finish(service, "nope", "{}")
    messages.add(_assert_generic_failure(r, c))
    assert len(messages) == 1


# ---- Second factor (mfa_token) ----------------------------------------------


@pytest.mark.asyncio
async def test_mfa_success_limits_options_and_binds_challenge(service, _fake_redis):
    user, _ = _make_user(service)
    authn = await _enroll(service, user)
    token = _mfa_token(user)
    start, sctx = await _start(service, token)
    assert _code(sctx) is None
    options = json.loads(start.options_json)
    assert len(options["allowCredentials"]) == 1
    assert options["userVerification"] == "preferred"
    stored = json.loads(_fake_redis.data[f"webauthn-challenge:{start.challenge_id}"])
    assert stored["purpose"] == "mfa"
    assert stored["data"]["jti"] == _jti(token)
    assert stored["data"]["user_id"] == str(user.id)
    cred = authn.authenticate(_challenge_of(start.options_json), uv=False)
    resp, ctx = await _finish(service, start.challenge_id, cred)
    assert _code(ctx) is None and resp.access_token == "access"
    assert "login.passkey_success" in _audit_actions(service)


@pytest.mark.asyncio
async def test_mfa_other_users_passkey_is_rejected_and_counted(service, _fake_redis):
    alice, _ = _make_user(service)
    bob, _ = _make_user(service)
    await _enroll(service, alice)
    bob_key = await _enroll(service, bob)
    token = _mfa_token(alice)
    resp, ctx = await _login_with(service, bob_key, mfa_token=token)
    _assert_generic_failure(resp, ctx)
    assert int(_fake_redis.data[totp_attempt_key(_jti(token))]) == 1
    assert "login.passkey_success" not in _audit_actions(service)


@pytest.mark.asyncio
async def test_mfa_bad_signature_increments_counter(service, _fake_redis):
    user, _ = _make_user(service)
    authn = await _enroll(service, user)
    token = _mfa_token(user)
    resp, ctx = await _login_with(service, authn, mfa_token=token, tamper=True)
    _assert_generic_failure(resp, ctx)
    assert int(_fake_redis.data[totp_attempt_key(_jti(token))]) == 1


@pytest.mark.asyncio
async def test_mfa_locked_token_rejects_valid_passkey(service, _fake_redis):
    user, _ = _make_user(service)
    authn = await _enroll(service, user)
    token = _mfa_token(user)
    start, _ = await _start(service, token)
    cred = authn.authenticate(_challenge_of(start.options_json))
    _fake_redis.data[totp_attempt_key(_jti(token))] = 5
    resp, ctx = await _finish(service, start.challenge_id, cred)
    assert resp.access_token == ""
    assert _code(ctx) == grpc.StatusCode.RESOURCE_EXHAUSTED


@pytest.mark.asyncio
async def test_mfa_start_locked_token_is_resource_exhausted(service, _fake_redis):
    user, _ = _make_user(service)
    await _enroll(service, user)
    token = _mfa_token(user)
    _fake_redis.data[totp_attempt_key(_jti(token))] = 5
    resp, ctx = await _start(service, token)
    assert _code(ctx) == grpc.StatusCode.RESOURCE_EXHAUSTED
    assert resp.challenge_id == ""


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["garbage", "expired", "wrong_typ"])
async def test_mfa_start_invalid_token_is_unauthenticated(service, kind):
    user, _ = _make_user(service)
    await _enroll(service, user)
    token = {
        "garbage": "not-a-jwt",
        "expired": _mfa_token(user, minutes=-5),
        "wrong_typ": _mfa_token(user, typ="access"),
    }[kind]
    resp, ctx = await _start(service, token)
    assert _code(ctx) == grpc.StatusCode.UNAUTHENTICATED
    assert resp.challenge_id == ""


@pytest.mark.asyncio
async def test_mfa_start_for_user_without_passkey_is_refused(service):
    user, _ = _make_user(service, totp=True)
    resp, ctx = await _start(service, _mfa_token(user))
    assert resp.challenge_id == "" and _code(ctx) is not None


@pytest.mark.asyncio
async def test_mfa_inactive_account_rejected(service):
    user, _ = _make_user(service)
    authn = await _enroll(service, user)
    _set_active(service, user, False)
    resp, ctx = await _login_with(service, authn, mfa_token=_mfa_token(user))
    _assert_generic_failure(resp, ctx)


@pytest.mark.asyncio
async def test_login_challenge_cannot_be_used_after_mfa_failure_replay(service):
    user, _ = _make_user(service)
    authn = await _enroll(service, user)
    token = _mfa_token(user)
    start, _ = await _start(service, token)
    good = authn.authenticate(_challenge_of(start.options_json))
    bad = authn.authenticate(_challenge_of(start.options_json), tamper=True)
    r1, c1 = await _finish(service, start.challenge_id, bad)
    _assert_generic_failure(r1, c1)
    r2, c2 = await _finish(service, start.challenge_id, good)
    _assert_generic_failure(r2, c2)  # challenge burned by the first attempt


# ---- Throttle / Redis ---------------------------------------------------------


@pytest.mark.asyncio
async def test_passwordless_start_is_throttled_per_ip(service):
    for _ in range(passkey_rate_limit.PASSKEY_START_LIMIT):
        _, ctx = await _start(service, ip="198.51.100.1")
        assert _code(ctx) is None
    resp, ctx = await _start(service, ip="198.51.100.1")
    assert _code(ctx) == grpc.StatusCode.RESOURCE_EXHAUSTED
    assert resp.challenge_id == ""
    _, other = await _start(service, ip="198.51.100.2")
    assert _code(other) is None


@pytest.mark.asyncio
async def test_mfa_start_is_not_counted_by_ip_throttle(service, _fake_redis):
    user, _ = _make_user(service)
    await _enroll(service, user)
    await _start(service, _mfa_token(user))
    assert not any(k.startswith("passkey-login-start") for k in _fake_redis.data)


@pytest.mark.asyncio
async def test_start_fails_closed_when_redis_down(service):
    with patch(
        "services.totp_rate_limit._redis_client", side_effect=RuntimeError("down")
    ):
        resp, ctx = await _start(service)
    assert resp.challenge_id == ""
    assert _code(ctx) == grpc.StatusCode.UNAVAILABLE


@pytest.mark.asyncio
async def test_finish_without_redis_gives_no_session(service):
    user, _ = _make_user(service)
    authn = await _enroll(service, user)
    start, _ = await _start(service)
    cred = authn.authenticate(_challenge_of(start.options_json))
    with patch(
        "services.totp_rate_limit._redis_client", side_effect=RuntimeError("down")
    ):
        resp, ctx = await _finish(service, start.challenge_id, cred)
    assert resp.access_token == ""
    assert _code(ctx) == grpc.StatusCode.UNAVAILABLE


# ---- Recovery code for a passkey-only account ------------------------------


async def _verify(service, user, code, token=None):
    ctx = _ctx()
    resp = await service.VerifyTotpLogin(
        auth_pb2.VerifyTotpLoginRequest(mfa_token=token or _mfa_token(user), code=code),
        ctx,
    )
    return resp, ctx


@pytest.mark.asyncio
async def test_passkey_only_user_logs_in_with_recovery_code(service):
    user, _ = _make_user(service)
    await _enroll(service, user)
    codes = _seed_codes(service, user)
    resp, ctx = await _verify(service, user, codes[0])
    assert _code(ctx) is None and resp.access_token == "access"
    assert "login.recovery_code_used" in _audit_actions(service)


@pytest.mark.asyncio
async def test_passkey_only_user_six_digit_code_fails_cleanly(service):
    user, _ = _make_user(service)
    await _enroll(service, user)
    resp, ctx = await _verify(service, user, "123456")
    assert resp.access_token == ""
    assert _code(ctx) == grpc.StatusCode.UNAUTHENTICATED


# ---- Interceptor / logging -----------------------------------------------------


@pytest.mark.parametrize("method", ["StartPasskeyLogin", "FinishPasskeyLogin"])
def test_login_rpcs_are_public(method):
    assert f"/aegis.v2.AuthService/{method}" in AuthInterceptor._PUBLIC_METHODS


def test_public_methods_only_gained_the_two_login_rpcs():
    assert {m for m in AuthInterceptor._PUBLIC_METHODS if "Passkey" in m} == {
        "/aegis.v2.AuthService/StartPasskeyLogin",
        "/aegis.v2.AuthService/FinishPasskeyLogin",
    }


@pytest.mark.asyncio
async def test_failures_do_not_log_secrets(service, caplog):
    user, _ = _make_user(service)
    authn = await _enroll(service, user)
    start, _ = await _start(service)
    cred = authn.authenticate(_challenge_of(start.options_json), tamper=True)
    with caplog.at_level("DEBUG"):
        await _finish(service, start.challenge_id, cred)
    text = caplog.text
    raw = json.loads(start.options_json)["challenge"]
    assert raw not in text and json.loads(cred)["id"] not in text


# ---- M1: challenge id hardening ---------------------------------------------


@pytest.mark.asyncio
async def test_registration_challenge_unreachable_through_public_login(
    service, _fake_redis
):
    user, _ = _make_user(service)
    start, _ = await _start_registration(service, user)
    pending = [k for k in _fake_redis.data]
    assert pending
    reg_id = f"reg-{user.id.hex}"
    for cid in (reg_id, f"webauthn-challenge:{reg_id}", user.id.hex):
        resp, ctx = await _finish(service, cid, "{}")
        _assert_generic_failure(resp, ctx)
    assert sorted(_fake_redis.data) == sorted(pending)  # nothing burned


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "bad", ["", "x" * 5000, "../etc", "A" * 32, "g" * 32, "0" * 31, "0" * 33]
)
async def test_malformed_challenge_id_never_reaches_redis(service, bad):
    with patch("services.totp_rate_limit._redis_client") as client:
        resp, ctx = await _finish(service, bad, "{}")
    client.assert_not_called()
    _assert_generic_failure(resp, ctx)


async def _start_registration(service, user):
    ctx = MagicMock()
    with patch("grpc_services.utils.get_identity") as g:
        g.return_value = {
            "user_id": str(user.id),
            "workspace_id": str(uuid.uuid4()),
            "role": "owner",
        }
        resp = await service.StartPasskeyRegistration(
            auth_pb2.StartPasskeyRegistrationRequest(password="pw"), ctx
        )
    return resp, ctx
