import base64
import json
import uuid
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import grpc
import pyotp
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import aegis.v2.auth_pb2 as auth_pb2
from grpc_services.auth import AuthService
from models import Base
from models.audit_log import AuditLog
from models.recovery_code import RecoveryCode
from models.user import User, UserRole
from models.webauthn_credential import WebauthnCredential
from services import recovery_codes as rc
from services import webauthn_challenges
from utils.auth_utils import hash_password
from utils.totp_crypto import encrypt_secret

from test_webauthn_service import SoftwareAuthenticator


class _FakeRedis:
    def __init__(self):
        self.data = {}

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
def service():
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    svc = AuthService()
    svc._session_factory = sessionmaker(engine, expire_on_commit=False)
    yield svc
    engine.dispose()


def _make_user(service, totp=False):
    secret = pyotp.random_base32()
    user = User(
        id=uuid.uuid4(),
        name="U",
        email=f"{uuid.uuid4().hex[:8]}@b.com",
        password_hash=hash_password("pw"),
        is_active=True,
        role=UserRole.owner,
    )
    if totp:
        user.totp_secret_encrypted = encrypt_secret(secret)
        user.totp_enabled_at = datetime.now(timezone.utc)
    with service.session_factory() as db:
        db.add(user)
        db.commit()
    user.workspace_id = uuid.uuid4()
    return user, secret


def _identity(user):
    return {
        "user_id": str(user.id),
        "workspace_id": str(user.workspace_id),
        "role": "owner",
    }


async def _call(service, user, method, request, context=None):
    context = context or MagicMock()
    with patch("grpc_services.utils.get_identity") as g:
        g.return_value = _identity(user)
        resp = await getattr(service, method)(request, context)
    return resp, context


def _status(context):
    return context.set_code.call_args.args[0] if context.set_code.called else None


async def _start(service, user, password="pw"):
    resp, ctx = await _call(
        service,
        user,
        "StartPasskeyRegistration",
        auth_pb2.StartPasskeyRegistrationRequest(password=password),
    )
    return resp, ctx


def _challenge_of(options_json):
    raw = json.loads(options_json)["challenge"]
    return base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))


async def _register(service, user, authenticator=None, name="My key"):
    """Full start+finish; returns (response, context, authenticator)."""
    authenticator = authenticator or SoftwareAuthenticator()
    start, _ = await _start(service, user)
    credential = authenticator.register(_challenge_of(start.options_json))
    resp, ctx = await _call(
        service,
        user,
        "FinishPasskeyRegistration",
        auth_pb2.FinishPasskeyRegistrationRequest(
            credential_json=credential, name=name
        ),
    )
    return resp, ctx, authenticator


def _rows(service, user):
    with service.session_factory() as db:
        return db.query(RecoveryCode).filter(RecoveryCode.user_id == user.id).all()


def _audit_actions(service):
    with service.session_factory() as db:
        return [a.action for a in db.query(AuditLog).all()]


def _seed_codes(service, user):
    with service.session_factory() as db:
        codes = rc.replace_codes(db, user.id)
        db.commit()
    return codes


def _add_credential(service, user, name="K"):
    cred_id = uuid.uuid4()
    with service.session_factory() as db:
        db.add(
            WebauthnCredential(
                id=cred_id,
                user_id=user.id,
                credential_id=uuid.uuid4().hex,
                public_key=b"k",
                name=name,
            )
        )
        db.commit()
    return cred_id


# ---- StartPasskeyRegistration ----------------------------------------------


@pytest.mark.asyncio
async def test_start_returns_options_and_stores_challenge(service, _fake_redis):
    user, _ = _make_user(service)
    resp, ctx = await _start(service, user)
    options = json.loads(resp.options_json)
    assert options["challenge"]
    assert _status(ctx) is None
    assert any(k.startswith("webauthn-challenge-reg:") for k in _fake_redis.data)


@pytest.mark.asyncio
async def test_start_wrong_password_unauthenticated_and_no_challenge(
    service, _fake_redis
):
    user, _ = _make_user(service)
    resp, ctx = await _start(service, user, password="nope")
    assert resp.options_json == ""
    assert _status(ctx) == grpc.StatusCode.UNAUTHENTICATED
    assert _fake_redis.data == {}


@pytest.mark.asyncio
async def test_start_redis_down_is_unavailable(service):
    user, _ = _make_user(service)
    broken = MagicMock()
    broken.set.side_effect = ConnectionError("down")
    with patch("services.totp_rate_limit._redis_client", return_value=broken):
        resp, ctx = await _start(service, user)
    assert resp.options_json == ""
    assert _status(ctx) == grpc.StatusCode.UNAVAILABLE


@pytest.mark.asyncio
async def test_start_excludes_existing_credentials(service):
    user, _ = _make_user(service)
    _, _, auth = await _register(service, user)
    start, _ = await _start(service, user)
    exclude = json.loads(start.options_json)["excludeCredentials"]
    assert len(exclude) == 1


# ---- FinishPasskeyRegistration ---------------------------------------------


@pytest.mark.asyncio
async def test_finish_stores_credential_audits_and_issues_codes_once(service):
    user, _ = _make_user(service)
    resp, ctx, _ = await _register(service, user, name="Laptop")
    assert _status(ctx) is None
    assert resp.passkey.name == "Laptop"
    assert resp.passkey.id
    assert len(resp.recovery_codes) == 10
    assert len(_rows(service, user)) == 10
    assert "passkey.registered" in _audit_actions(service)
    with service.session_factory() as db:
        cred = db.query(WebauthnCredential).one()
        assert cred.user_id == user.id
        assert cred.transports == "internal,hybrid"

    resp2, _, _ = await _register(service, user, name="Phone")
    assert list(resp2.recovery_codes) == []
    assert len(_rows(service, user)) == 10


@pytest.mark.asyncio
async def test_finish_does_not_issue_codes_when_already_generated(service):
    user, _ = _make_user(service, totp=True)
    _seed_codes(service, user)
    resp, _, _ = await _register(service, user)
    assert list(resp.recovery_codes) == []
    assert len(_rows(service, user)) == 10


@pytest.mark.asyncio
async def test_finish_does_not_revoke_sessions(service):
    user, _ = _make_user(service)
    with patch("grpc_services.auth.mark_session_revoked") as revoked:
        await _register(service, user)
    revoked.assert_not_called()


@pytest.mark.asyncio
async def test_finish_without_challenge_is_rejected_not_500(service):
    user, _ = _make_user(service)
    auth = SoftwareAuthenticator()
    credential = auth.register(b"x" * 32)
    resp, ctx = await _call(
        service,
        user,
        "FinishPasskeyRegistration",
        auth_pb2.FinishPasskeyRegistrationRequest(credential_json=credential, name="n"),
    )
    assert not resp.HasField("passkey")
    assert _status(ctx) == grpc.StatusCode.INVALID_ARGUMENT


@pytest.mark.asyncio
async def test_finish_challenge_cannot_be_replayed(service):
    user, _ = _make_user(service)
    auth = SoftwareAuthenticator()
    start, _ = await _start(service, user)
    credential = auth.register(_challenge_of(start.options_json))
    request = auth_pb2.FinishPasskeyRegistrationRequest(
        credential_json=credential, name="n"
    )
    first, _ = await _call(service, user, "FinishPasskeyRegistration", request)
    second, ctx = await _call(service, user, "FinishPasskeyRegistration", request)
    assert first.passkey.id
    assert not second.HasField("passkey")
    assert _status(ctx) == grpc.StatusCode.INVALID_ARGUMENT


@pytest.mark.asyncio
async def test_finish_rejects_another_users_challenge(service):
    alice, _ = _make_user(service)
    bob, _ = _make_user(service)
    auth = SoftwareAuthenticator()
    start, _ = await _start(service, alice)
    credential = auth.register(_challenge_of(start.options_json))
    resp, ctx = await _call(
        service,
        bob,
        "FinishPasskeyRegistration",
        auth_pb2.FinishPasskeyRegistrationRequest(credential_json=credential, name="n"),
    )
    assert not resp.HasField("passkey")
    assert _status(ctx) == grpc.StatusCode.INVALID_ARGUMENT
    with service.session_factory() as db:
        assert db.query(WebauthnCredential).count() == 0


@pytest.mark.asyncio
async def test_finish_rejects_challenge_of_another_purpose(service):
    user, _ = _make_user(service)
    auth = SoftwareAuthenticator()
    cid_data = {"user_id": str(user.id), "challenge": "x"}
    webauthn_challenges.store("login", cid_data)
    resp, ctx = await _call(
        service,
        user,
        "FinishPasskeyRegistration",
        auth_pb2.FinishPasskeyRegistrationRequest(
            credential_json=auth.register(b"y" * 32), name="n"
        ),
    )
    assert not resp.HasField("passkey")
    assert _status(ctx) == grpc.StatusCode.INVALID_ARGUMENT


@pytest.mark.asyncio
async def test_finish_garbage_credential_is_invalid_argument(service):
    user, _ = _make_user(service)
    await _start(service, user)
    resp, ctx = await _call(
        service,
        user,
        "FinishPasskeyRegistration",
        auth_pb2.FinishPasskeyRegistrationRequest(credential_json="not json", name="n"),
    )
    assert not resp.HasField("passkey")
    assert _status(ctx) == grpc.StatusCode.INVALID_ARGUMENT


@pytest.mark.asyncio
async def test_finish_duplicate_credential_id_is_already_exists(service):
    alice, _ = _make_user(service)
    bob, _ = _make_user(service)
    auth = SoftwareAuthenticator()
    first, _, _ = await _register(service, alice, authenticator=auth)
    assert first.passkey.id
    resp, ctx, _ = await _register(service, bob, authenticator=auth)
    assert not resp.HasField("passkey")
    assert _status(ctx) == grpc.StatusCode.ALREADY_EXISTS
    assert _rows(service, bob) == []
    with service.session_factory() as db:
        assert db.query(WebauthnCredential).count() == 1


@pytest.mark.asyncio
async def test_finish_redis_down_is_unavailable(service):
    user, _ = _make_user(service)
    auth = SoftwareAuthenticator()
    broken = MagicMock()
    broken.getdel.side_effect = ConnectionError("down")
    with patch("services.totp_rate_limit._redis_client", return_value=broken):
        resp, ctx = await _call(
            service,
            user,
            "FinishPasskeyRegistration",
            auth_pb2.FinishPasskeyRegistrationRequest(
                credential_json=auth.register(b"z" * 32), name="n"
            ),
        )
    assert not resp.HasField("passkey")
    assert _status(ctx) == grpc.StatusCode.UNAVAILABLE


@pytest.mark.asyncio
async def test_finish_blank_name_gets_default(service):
    user, _ = _make_user(service)
    resp, _, _ = await _register(service, user, name="   ")
    assert resp.passkey.name


@pytest.mark.asyncio
async def test_finish_overlong_name_is_rejected_not_500(service):
    user, _ = _make_user(service)
    resp, ctx, _ = await _register(service, user, name="x" * 101)
    assert _status(ctx) == grpc.StatusCode.INVALID_ARGUMENT
    assert not resp.HasField("passkey")


@pytest.mark.asyncio
async def test_finish_strips_nul_from_name(service):
    user, _ = _make_user(service)
    resp, ctx, _ = await _register(service, user, name="my\x00key")
    assert _status(ctx) is None
    assert resp.passkey.name == "mykey"


@pytest.mark.asyncio
async def test_finish_deduplicates_transports(service):
    user, _ = _make_user(service)
    authn = SoftwareAuthenticator()
    start, _ = await _start(service, user)
    raw = json.loads(authn.register(_challenge_of(start.options_json)))
    raw["response"]["transports"] = ["usb"] * 60 + ["nfc"] * 60
    resp, ctx = await _call(
        service,
        user,
        "FinishPasskeyRegistration",
        auth_pb2.FinishPasskeyRegistrationRequest(
            credential_json=json.dumps(raw), name="k"
        ),
    )
    assert _status(ctx) is None
    with service.session_factory() as db:
        assert db.query(WebauthnCredential).one().transports == "usb,nfc"


@pytest.mark.asyncio
async def test_finish_overlong_credential_id_is_rejected_not_500(service):
    from services.webauthn_service import VerifiedRegistration

    user, _ = _make_user(service)
    start, _ = await _start(service, user)
    fake = VerifiedRegistration(b"\x01" * 2000, b"pk", 0, None)
    with patch("services.webauthn_service.verify_registration", return_value=fake):
        resp, ctx = await _call(
            service,
            user,
            "FinishPasskeyRegistration",
            auth_pb2.FinishPasskeyRegistrationRequest(credential_json="{}", name="k"),
        )
    assert _status(ctx) == grpc.StatusCode.INVALID_ARGUMENT
    with service.session_factory() as db:
        assert db.query(WebauthnCredential).count() == 0


@pytest.mark.asyncio
async def test_registration_db_error_does_not_log_credential_or_key(service, caplog):
    from sqlalchemy.exc import DataError

    user, _ = _make_user(service)
    start, _ = await _start(service, user)
    authn = SoftwareAuthenticator()
    cred_json = authn.register(_challenge_of(start.options_json))
    cred_id = json.loads(cred_json)["id"]
    leak = DataError(
        "INSERT INTO webauthn_credentials", {"credential_id": cred_id}, Exception("x")
    )
    with (
        patch("services.recovery_codes.ever_generated", side_effect=leak),
        caplog.at_level("DEBUG"),
    ):
        resp, ctx = await _call(
            service,
            user,
            "FinishPasskeyRegistration",
            auth_pb2.FinishPasskeyRegistrationRequest(
                credential_json=cred_json, name="k"
            ),
        )
    assert _status(ctx) == grpc.StatusCode.INTERNAL
    assert cred_id not in caplog.text
    assert "INSERT INTO" not in caplog.text


@pytest.mark.asyncio
async def test_delete_db_error_does_not_log_parameters(service, caplog):
    from sqlalchemy.exc import DataError

    user, _ = _make_user(service)
    cid = _add_credential(service, user)
    leak = DataError("DELETE ...", {"credential_id": "SECRET-CRED-ID"}, Exception("x"))
    with (
        patch.object(AuthService, "_passkey_count", side_effect=leak),
        caplog.at_level("DEBUG"),
    ):
        await _delete(service, user, cid)
    assert "SECRET-CRED-ID" not in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize("flow", ["delete", "disable", "register"])
async def test_recovery_code_decisions_lock_the_user_row(service, flow):
    from sqlalchemy.orm import Query

    user, secret = _make_user(service, totp=(flow == "disable"))
    cid = _add_credential(service, user) if flow == "delete" else None
    original = Query.with_for_update
    calls = []

    def spy(self, *a, **kw):
        calls.append(self.column_descriptions[0]["entity"])
        return original(self, *a, **kw)

    with patch.object(Query, "with_for_update", spy):
        if flow == "delete":
            await _delete(service, user, cid)
        elif flow == "disable":
            await _disable(service, user, secret)
        else:
            await _register(service, user)
    assert User in calls


# ---- ListPasskeys ----------------------------------------------------------


@pytest.mark.asyncio
async def test_list_returns_only_own_passkeys_without_secrets(service):
    alice, _ = _make_user(service)
    bob, _ = _make_user(service)
    _add_credential(service, alice, "A1")
    _add_credential(service, alice, "A2")
    _add_credential(service, bob, "B1")
    resp, _ = await _call(
        service, alice, "ListPasskeys", auth_pb2.ListPasskeysRequest()
    )
    assert sorted(p.name for p in resp.passkeys) == ["A1", "A2"]
    assert all(p.id and p.created_at.seconds for p in resp.passkeys)


@pytest.mark.asyncio
async def test_list_empty(service):
    user, _ = _make_user(service)
    resp, _ = await _call(service, user, "ListPasskeys", auth_pb2.ListPasskeysRequest())
    assert list(resp.passkeys) == []


# ---- DeletePasskey ---------------------------------------------------------


async def _delete(service, user, cred_id, password="pw"):
    return await _call(
        service,
        user,
        "DeletePasskey",
        auth_pb2.DeletePasskeyRequest(id=str(cred_id), password=password),
    )


@pytest.mark.asyncio
async def test_delete_wrong_password_unauthenticated(service):
    user, _ = _make_user(service)
    cid = _add_credential(service, user)
    resp, ctx = await _delete(service, user, cid, password="bad")
    assert resp.success is False
    assert _status(ctx) == grpc.StatusCode.UNAUTHENTICATED
    with service.session_factory() as db:
        assert db.query(WebauthnCredential).count() == 1


@pytest.mark.asyncio
async def test_delete_other_users_passkey_is_not_found(service):
    alice, _ = _make_user(service)
    bob, _ = _make_user(service)
    cid = _add_credential(service, bob)
    resp, ctx = await _delete(service, alice, cid)
    assert resp.success is False
    assert _status(ctx) == grpc.StatusCode.NOT_FOUND
    with service.session_factory() as db:
        assert db.query(WebauthnCredential).count() == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("bad_id", ["nope", "", str(uuid.uuid4())])
async def test_delete_unknown_or_malformed_id_is_not_found(service, bad_id):
    user, _ = _make_user(service)
    resp, ctx = await _call(
        service,
        user,
        "DeletePasskey",
        auth_pb2.DeletePasskeyRequest(id=bad_id, password="pw"),
    )
    assert resp.success is False
    assert _status(ctx) == grpc.StatusCode.NOT_FOUND


@pytest.mark.asyncio
async def test_delete_success_audits_and_keeps_sessions(service):
    user, _ = _make_user(service)
    cid = _add_credential(service, user)
    with patch("grpc_services.auth.mark_session_revoked") as revoked:
        resp, ctx = await _delete(service, user, cid)
    assert resp.success is True
    assert _status(ctx) is None
    revoked.assert_not_called()
    assert "passkey.deleted" in _audit_actions(service)
    with service.session_factory() as db:
        assert db.query(WebauthnCredential).count() == 0


@pytest.mark.asyncio
async def test_delete_last_passkey_with_totp_off_removes_codes(service):
    user, _ = _make_user(service)
    resp, _, _ = await _register(service, user)
    assert len(_rows(service, user)) == 10
    await _delete(service, user, resp.passkey.id)
    assert _rows(service, user) == []


@pytest.mark.asyncio
async def test_delete_last_passkey_with_totp_on_keeps_codes(service):
    user, _ = _make_user(service, totp=True)
    _seed_codes(service, user)
    cid = _add_credential(service, user)
    resp, _ = await _delete(service, user, cid)
    assert resp.success is True
    assert len(_rows(service, user)) == 10


@pytest.mark.asyncio
async def test_delete_non_last_passkey_keeps_codes(service):
    user, _ = _make_user(service)
    first, _, _ = await _register(service, user)
    await _register(service, user)
    await _delete(service, user, first.passkey.id)
    assert len(_rows(service, user)) == 10


# ---- DisableTotp lifecycle -------------------------------------------------


async def _disable(service, user, secret):
    from datetime import timedelta

    code = pyotp.TOTP(secret).at(datetime.now(timezone.utc) + timedelta(seconds=30))
    with patch("grpc_services.auth.mark_session_revoked"):
        return await _call(
            service,
            user,
            "DisableTotp",
            auth_pb2.DisableTotpRequest(password="pw", code=code),
        )


@pytest.mark.asyncio
async def test_disable_totp_with_passkey_left_keeps_codes(service):
    user, secret = _make_user(service, totp=True)
    _seed_codes(service, user)
    _add_credential(service, user)
    resp, _ = await _disable(service, user, secret)
    assert resp.success is True
    assert len(_rows(service, user)) == 10


@pytest.mark.asyncio
async def test_disable_totp_without_passkey_removes_codes(service):
    user, secret = _make_user(service, totp=True)
    _seed_codes(service, user)
    resp, _ = await _disable(service, user, secret)
    assert resp.success is True
    assert _rows(service, user) == []


# ---- RegenerateRecoveryCodes ----------------------------------------------


@pytest.mark.asyncio
async def test_passkey_only_user_regenerates_with_password_only(service):
    user, _ = _make_user(service)
    await _register(service, user)
    resp, ctx = await _call(
        service,
        user,
        "RegenerateRecoveryCodes",
        auth_pb2.RegenerateRecoveryCodesRequest(password="pw", code=""),
    )
    assert _status(ctx) is None
    assert len(resp.recovery_codes) == 10


@pytest.mark.asyncio
async def test_passkey_only_regenerate_requires_password(service):
    user, _ = _make_user(service)
    await _register(service, user)
    resp, ctx = await _call(
        service,
        user,
        "RegenerateRecoveryCodes",
        auth_pb2.RegenerateRecoveryCodesRequest(password="bad", code=""),
    )
    assert list(resp.recovery_codes) == []
    assert _status(ctx) == grpc.StatusCode.UNAUTHENTICATED


@pytest.mark.asyncio
async def test_totp_user_with_passkey_still_needs_totp_code(service):
    user, secret = _make_user(service, totp=True)
    _add_credential(service, user)
    resp, ctx = await _call(
        service,
        user,
        "RegenerateRecoveryCodes",
        auth_pb2.RegenerateRecoveryCodesRequest(password="pw", code=""),
    )
    assert list(resp.recovery_codes) == []
    assert _status(ctx) == grpc.StatusCode.INVALID_ARGUMENT
    ok, ctx2 = await _call(
        service,
        user,
        "RegenerateRecoveryCodes",
        auth_pb2.RegenerateRecoveryCodesRequest(
            password="pw", code=pyotp.TOTP(secret).now()
        ),
    )
    assert len(ok.recovery_codes) == 10


@pytest.mark.asyncio
async def test_regenerate_without_any_second_factor_is_precondition_failed(service):
    user, _ = _make_user(service)
    resp, ctx = await _call(
        service,
        user,
        "RegenerateRecoveryCodes",
        auth_pb2.RegenerateRecoveryCodesRequest(password="pw", code=""),
    )
    assert list(resp.recovery_codes) == []
    assert _status(ctx) == grpc.StatusCode.FAILED_PRECONDITION


# ---- GetMe -----------------------------------------------------------------


@pytest.mark.asyncio
async def test_get_me_reports_passkey_count_and_codes(service):
    user, _ = _make_user(service)
    me, _ = await _call(service, user, "GetMe", auth_pb2.GetMeRequest())
    assert me.passkey_count == 0
    assert me.recovery_codes_generated is False

    await _register(service, user)
    me, _ = await _call(service, user, "GetMe", auth_pb2.GetMeRequest())
    assert me.passkey_count == 1
    assert me.totp_enabled is False
    assert me.recovery_codes_remaining == 10
    assert me.recovery_codes_generated is True


# ---- Interceptor -----------------------------------------------------------


@pytest.mark.parametrize(
    "method",
    [
        "StartPasskeyRegistration",
        "FinishPasskeyRegistration",
        "ListPasskeys",
        "DeletePasskey",
    ],
)
def test_registration_rpcs_are_not_public(method):
    from grpc_services.interceptors import AuthInterceptor

    assert f"/aegis.v2.AuthService/{method}" not in AuthInterceptor._PUBLIC_METHODS
