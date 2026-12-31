import asyncio
import logging
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import grpc
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Query, sessionmaker
from sqlalchemy.pool import StaticPool

import aegis.v2.auth_pb2 as auth_pb2
from grpc_services.auth import AuthErrorCode, AuthService
from models import Base
from models.audit_log import AuditLog
from models.notification import Notification
from models.recovery_code import RecoveryCode
from models.refresh_token import RefreshToken
from models.security_recovery_request import SecurityRecoveryRequest
from models.trusted_device import TrustedDevice
from models.user import User, UserRole
from models.user_session import UserSession
from models.webauthn_credential import WebauthnCredential
from models.workspace import Workspace
from models.workspace_membership import WorkspaceMembership
from services import recovery_rate_limit as rl
from utils.auth_utils import hash_password
from utils.token_utils import generate_opaque_token, hash_token
from utils.totp_crypto import encrypt_secret

PW = "correct-horse-battery"
IP = "203.0.113.9"


class _FakeRedis:
    def __init__(self):
        self.data = {}

    def set(self, key, value, ex=None, nx=False):
        if nx and key in self.data:
            return None
        self.data[key] = value
        return True

    def incr(self, key):
        self.data[key] = int(self.data.get(key, 0)) + 1
        return self.data[key]

    def get(self, key):
        v = self.data.get(key)
        return None if v is None else str(v)

    def delete(self, key):
        self.data.pop(key, None)


@pytest.fixture(autouse=True)
def fake_redis():
    fake = _FakeRedis()
    with (
        patch("services.totp_rate_limit._redis_client", return_value=fake),
        patch("grpc_services.auth.mark_session_revoked"),
    ):
        yield fake


@pytest.fixture
def mails():
    with (
        patch("grpc_services.auth.send_security_recovery_requested_email") as req,
        patch("grpc_services.auth.send_security_recovery_completed_email") as done,
    ):
        req.return_value = True
        done.return_value = True
        yield req, done


@pytest.fixture
def service():
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    svc = AuthService(email_service=MagicMock())
    svc._session_factory = sessionmaker(engine, expire_on_commit=False)
    yield svc
    engine.dispose()


def _solo(service, *, active=True, totp=True, passkeys=0, email=None):
    """Self-registered user: owns a private workspace (eligible)."""
    ws = Workspace(id=uuid.uuid4(), name="Mine", visibility="private")
    user = User(
        id=uuid.uuid4(),
        name="Solo",
        email=email or f"{uuid.uuid4().hex[:8]}@b.com",
        password_hash=hash_password(PW),
        is_active=active,
        role=UserRole.owner,
        workspace_id=ws.id,
    )
    with service.session_factory() as db:
        db.add(ws)
        db.flush()
        ws.owner_id = user.id
        db.add(user)
        db.flush()
        db.add(
            WorkspaceMembership(
                user_id=user.id, workspace_id=ws.id, role=UserRole.owner
            )
        )
        u = db.get(User, user.id)
        if totp:
            u.totp_secret_encrypted = encrypt_secret("JBSWY3DPEHPK3PXP")
            u.totp_enabled_at = datetime.now(timezone.utc)
            u.totp_last_used_step = 5
        for i in range(passkeys):
            db.add(
                WebauthnCredential(
                    user_id=user.id,
                    credential_id=uuid.uuid4().hex,
                    public_key=b"k",
                    name=f"K{i}",
                )
            )
        if totp or passkeys:
            for i in range(10):
                db.add(RecoveryCode(user_id=user.id, code_hash=f"h{i}"))
        for _ in range(2):
            s = UserSession(user_id=user.id)
            db.add(s)
            db.flush()
            db.add(
                RefreshToken(
                    user_id=user.id,
                    token_hash=uuid.uuid4().hex,
                    expires_at=datetime.now(timezone.utc) + timedelta(days=1),
                    session_id=s.id,
                )
            )
        db.add(
            RefreshToken(
                user_id=user.id,
                token_hash=uuid.uuid4().hex,
                expires_at=datetime.now(timezone.utc) + timedelta(days=1),
            )
        )
        db.commit()
    return user


def _managed(service):
    """Member of someone else's shared workspace, owns no private workspace."""
    ws = Workspace(id=uuid.uuid4(), name="Acme", visibility="shared")
    owner = _solo(service, totp=False)
    user = User(
        id=uuid.uuid4(),
        name="Mem",
        email=f"{uuid.uuid4().hex[:8]}@b.com",
        password_hash=hash_password(PW),
        is_active=True,
        role=UserRole.viewer,
        workspace_id=ws.id,
        totp_secret_encrypted=encrypt_secret("JBSWY3DPEHPK3PXP"),
        totp_enabled_at=datetime.now(timezone.utc),
    )
    with service.session_factory() as db:
        ws.owner_id = owner.id
        db.add(ws)
        db.flush()
        db.add(user)
        db.flush()
        db.add(
            WorkspaceMembership(
                user_id=user.id, workspace_id=ws.id, role=UserRole.viewer
            )
        )
        db.commit()
    return user


def _recovery(service, user, *, token=None, executable_in=timedelta(hours=-1), **kw):
    token = token or generate_opaque_token("aegis_rec_")
    now = datetime.now(timezone.utc)
    row = SecurityRecoveryRequest(
        user_id=user.id,
        token_hash=hash_token(token),
        executable_at=now + executable_in,
        expires_at=kw.pop("expires_at", now + timedelta(days=6)),
        **kw,
    )
    with service.session_factory() as db:
        db.add(row)
        db.commit()
    return token


def _ctx():
    context = MagicMock()
    context.invocation_metadata.return_value = (("client-ip", IP),)
    return context


def _status(context):
    return context.set_code.call_args.args[0] if context.set_code.called else None


async def _drain(service):
    if service._background_tasks:
        await asyncio.gather(*list(service._background_tasks))


async def _request(service, email, ip=IP):
    context = MagicMock()
    context.invocation_metadata.return_value = (("client-ip", ip),)
    resp = await service.RequestSecurityRecovery(
        auth_pb2.RequestSecurityRecoveryRequest(email=email), context
    )
    await _drain(service)
    return resp, _status(context)


async def _complete(service, token, password=PW):
    context = _ctx()
    resp = await service.CompleteSecurityRecovery(
        auth_pb2.CompleteSecurityRecoveryRequest(token=token, password=password),
        context,
    )
    return resp, _status(context)


async def _get(service, token):
    context = _ctx()
    resp = await service.GetSecurityRecovery(
        auth_pb2.GetSecurityRecoveryRequest(token=token), context
    )
    return resp, _status(context)


async def _cancel(service, token):
    context = _ctx()
    resp = await service.CancelSecurityRecovery(
        auth_pb2.CancelSecurityRecoveryRequest(token=token), context
    )
    return resp, _status(context)


def _rows(service):
    with service.session_factory() as db:
        return db.query(SecurityRecoveryRequest).all()


def _audits(service, action):
    with service.session_factory() as db:
        return db.query(AuditLog).filter_by(action=action).all()


def _aware(dt):
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


# ---------------------------------------------------------------- request


@pytest.mark.asyncio
async def test_request_unknown_inactive_managed_and_factorless_are_identical_and_silent(
    service, mails
):
    inactive = _solo(service, active=False)
    factorless = _solo(service, totp=False)
    managed = _managed(service)
    results = []
    for email in (
        "nobody@nowhere.com",
        inactive.email,
        managed.email,
        factorless.email,
    ):
        resp, code = await _request(service, email)
        results.append((resp.SerializeToString(), code))
    assert len(set(results)) == 1
    assert results[0][1] is None
    assert _rows(service) == []
    mails[0].assert_not_called()
    with service.session_factory() as db:
        assert db.query(Notification).count() == 0


@pytest.mark.asyncio
async def test_request_creates_request_notifies_and_emails(service, mails):
    user = _solo(service, email="Solo@B.com")
    resp, code = await _request(service, "  solo@b.COM ")
    assert code is None and resp.SerializeToString() == b""
    (row,) = _rows(service)
    assert row.user_id == user.id
    assert row.requested_ip == IP
    assert abs(
        (_aware(row.executable_at) - _aware(row.created_at)) - timedelta(hours=72)
    ) < timedelta(seconds=1)
    assert abs(
        (_aware(row.expires_at) - _aware(row.created_at)) - timedelta(days=7)
    ) < timedelta(seconds=1)
    assert len(row.token_hash) == 64
    mails[0].assert_called_once()
    kwargs = mails[0].call_args.kwargs
    assert kwargs["to"] == "Solo@B.com"
    raw = kwargs["finalize_url"].split("token=")[1]
    assert raw.startswith("aegis_rec_")
    assert hash_token(raw) == row.token_hash
    assert raw not in row.token_hash
    with service.session_factory() as db:
        (n,) = db.query(Notification).all()
        assert n.user_id == user.id and n.type == "security_recovery_requested"
        assert raw not in str(n.payload)
    (audit,) = _audits(service, "security.recovery_requested")
    assert audit.user_id == user.id and audit.target_id == str(user.id)
    assert raw not in str(audit.details)


@pytest.mark.asyncio
async def test_request_email_failure_is_swallowed(service, mails):
    _solo(service, email="a@b.com")
    mails[0].side_effect = RuntimeError("smtp down")
    resp, code = await _request(service, "a@b.com")
    assert code is None
    assert len(_rows(service)) == 1


@pytest.mark.asyncio
async def test_new_request_cancels_the_previous_one(service, mails):
    user = _solo(service, email="a@b.com")
    old = _recovery(service, user, executable_in=timedelta(hours=10))
    await _request(service, "a@b.com")
    rows = _rows(service)
    assert len(rows) == 2
    old_row = next(r for r in rows if r.token_hash == hash_token(old))
    assert old_row.cancelled_at is not None
    assert sum(1 for r in rows if r.cancelled_at is None) == 1
    resp, code = await _complete(service, old)
    assert code == grpc.StatusCode.NOT_FOUND


@pytest.mark.asyncio
async def test_passkey_only_account_is_eligible(service, mails):
    _solo(service, totp=False, passkeys=1, email="p@b.com")
    await _request(service, "p@b.com")
    assert len(_rows(service)) == 1


@pytest.mark.asyncio
async def test_email_cap_is_neutral_and_creates_nothing(service, mails):
    _solo(service, email="a@b.com")
    codes = []
    for _ in range(3):
        _, code = await _request(service, "a@b.com")
        codes.append(code)
    assert len(_rows(service)) == 3
    resp, code = await _request(service, "A@b.com")
    assert code is None and resp.SerializeToString() == b""
    assert len(_rows(service)) == 3
    assert mails[0].call_count == 3
    for _ in range(5):
        _, code = await _request(service, "a@b.com")
        assert code is None
    assert len(_rows(service)) == 3


@pytest.mark.asyncio
async def test_ip_cap_is_resource_exhausted(service, mails):
    for i in range(rl.REQUEST_IP_LIMIT):
        _, code = await _request(service, f"u{i}@b.com")
        assert code is None
    resp, code = await _request(service, "another@b.com")
    assert code == grpc.StatusCode.RESOURCE_EXHAUSTED
    # another IP is unaffected
    _, code = await _request(service, "x@b.com", ip="198.51.100.1")
    assert code is None


@pytest.mark.asyncio
async def test_redis_down_request_neutral_complete_unavailable(service, mails):
    user = _solo(service, email="a@b.com")
    token = _recovery(service, user)
    with patch("services.totp_rate_limit._redis_client", side_effect=OSError("down")):
        resp, code = await _request(service, "a@b.com")
        assert code is None and resp.SerializeToString() == b""
        assert len(_rows(service)) == 1  # only the pre-seeded one
        mails[0].assert_not_called()
        resp, code = await _complete(service, token)
        assert code == grpc.StatusCode.UNAVAILABLE
    with service.session_factory() as db:
        assert db.get(User, user.id).totp_enabled_at is not None


# ---------------------------------------------------------------- get


@pytest.mark.asyncio
async def test_get_status_values(service):
    user = _solo(service)
    now = datetime.now(timezone.utc)
    pending = _recovery(service, user, executable_in=timedelta(hours=5))
    ready = _recovery(service, user, executable_in=timedelta(hours=-5))
    cancelled = _recovery(service, user, cancelled_at=now)
    expired = _recovery(
        service, user, executable_in=timedelta(days=-7), expires_at=now - timedelta(1)
    )
    completed = _recovery(service, user, completed_at=now)
    for token, expected in (
        (pending, "pending"),
        (ready, "ready"),
        (cancelled, "cancelled"),
        (expired, "expired"),
        (completed, "completed"),
    ):
        resp, code = await _get(service, token)
        assert code is None and resp.status == expected, expected
        assert resp.HasField("executable_at") and resp.HasField("expires_at")
    resp, code = await _get(service, "aegis_rec_unknown")
    assert code == grpc.StatusCode.NOT_FOUND
    resp, code = await _get(service, "")
    assert code == grpc.StatusCode.NOT_FOUND


# ---------------------------------------------------------------- cancel


@pytest.mark.asyncio
async def test_cancel_pending_ok_idempotent_when_cancelled_and_refused_when_completed(
    service,
):
    user = _solo(service)
    pending = _recovery(service, user, executable_in=timedelta(hours=5))
    resp, code = await _cancel(service, pending)
    assert code is None and resp.success is True
    (row,) = _rows(service)
    assert row.cancelled_at is not None
    (audit,) = _audits(service, "security.recovery_cancelled")
    assert audit.user_id == user.id
    resp, code = await _cancel(service, pending)
    assert code is None and resp.success is True
    assert len(_audits(service, "security.recovery_cancelled")) == 1
    done = _recovery(service, user, completed_at=datetime.now(timezone.utc))
    resp, code = await _cancel(service, done)
    assert code == grpc.StatusCode.FAILED_PRECONDITION and resp.success is False
    resp, code = await _cancel(service, "aegis_rec_unknown")
    assert code == grpc.StatusCode.NOT_FOUND


@pytest.mark.asyncio
async def test_cancel_mine_only_touches_own_requests(service):
    me = _solo(service)
    other = _solo(service)
    mine = _recovery(service, me, executable_in=timedelta(hours=5))
    mine2 = _recovery(service, me, executable_in=timedelta(hours=6))
    theirs = _recovery(service, other, executable_in=timedelta(hours=5))
    context = _ctx()
    identity = {
        "user_id": str(me.id),
        "workspace_id": str(me.workspace_id),
        "role": "owner",
    }
    with patch("grpc_services.utils.get_identity", return_value=identity):
        resp = await service.CancelMySecurityRecovery(
            auth_pb2.CancelMySecurityRecoveryRequest(), context
        )
    assert resp.cancelled_count == 2
    with service.session_factory() as db:
        by_hash = {r.token_hash: r for r in db.query(SecurityRecoveryRequest).all()}
    assert by_hash[hash_token(mine)].cancelled_at is not None
    assert by_hash[hash_token(mine2)].cancelled_at is not None
    assert by_hash[hash_token(theirs)].cancelled_at is None
    assert len(_audits(service, "security.recovery_cancelled")) == 2
    assert all(
        a.user_id == me.id for a in _audits(service, "security.recovery_cancelled")
    )


@pytest.mark.asyncio
async def test_get_me_exposes_pending_recovery(service):
    user = _solo(service)
    identity = {
        "user_id": str(user.id),
        "workspace_id": str(user.workspace_id),
        "role": "owner",
    }

    async def me():
        with patch("grpc_services.utils.get_identity", return_value=identity):
            return await service.GetMe(auth_pb2.GetMeRequest(), _ctx())

    assert (await me()).HasField("pending_security_recovery_at") is False
    _recovery(service, user, cancelled_at=datetime.now(timezone.utc))
    _recovery(service, user, completed_at=datetime.now(timezone.utc))
    _recovery(
        service,
        user,
        executable_in=timedelta(days=-8),
        expires_at=datetime.now(timezone.utc) - timedelta(days=1),
    )
    assert (await me()).HasField("pending_security_recovery_at") is False
    _recovery(service, user, executable_in=timedelta(hours=30))
    later = _recovery(service, user, executable_in=timedelta(hours=60))
    resp = await me()
    assert resp.HasField("pending_security_recovery_at")
    with service.session_factory() as db:
        row = (
            db.query(SecurityRecoveryRequest)
            .filter_by(token_hash=hash_token(later))
            .one()
        )
        # the earliest usable executable_at is exposed
    got = resp.pending_security_recovery_at.ToDatetime(tzinfo=timezone.utc)
    assert got < _aware(row.executable_at)


# ---------------------------------------------------------------- complete


@pytest.mark.asyncio
async def test_complete_before_delay_failed_precondition(service, mails):
    user = _solo(service)
    token = _recovery(service, user, executable_in=timedelta(hours=5))
    resp, code = await _complete(service, token)
    assert code == grpc.StatusCode.FAILED_PRECONDITION and resp.success is False
    with service.session_factory() as db:
        assert db.get(User, user.id).totp_enabled_at is not None


@pytest.mark.asyncio
async def test_complete_boundary_one_second_before_and_at_executable_at(service, mails):
    user = _solo(service)
    executable = datetime(2030, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    token = _recovery(
        service,
        user,
        executable_in=timedelta(0),
        expires_at=executable + timedelta(days=5),
    )
    with service.session_factory() as db:
        row = db.query(SecurityRecoveryRequest).one()
        row.executable_at = executable
        db.commit()

    class _Now(datetime):
        current = executable - timedelta(seconds=1)

        @classmethod
        def now(cls, tz=None):
            return cls.current

    with (
        patch("grpc_services.auth.datetime", _Now),
        patch("models.security_recovery_request.datetime", _Now),
    ):
        resp, code = await _complete(service, token)
        assert code == grpc.StatusCode.FAILED_PRECONDITION
        _Now.current = executable
        resp, code = await _complete(service, token)
        assert code is None and resp.success is True


@pytest.mark.asyncio
async def test_complete_wrong_password_unauthenticated_and_counted(
    service, mails, fake_redis
):
    user = _solo(service)
    token = _recovery(service, user)
    resp, code = await _complete(service, token, "wrong")
    assert code == grpc.StatusCode.UNAUTHENTICATED and resp.success is False
    assert fake_redis.data[f"recovery-complete-token:{hash_token(token)}"] == 1
    with service.session_factory() as db:
        assert db.get(User, user.id).totp_enabled_at is not None
    # TTL is the time left until expires_at (6 days here), not an hour
    with patch.object(
        rl, "acquire_complete_token", wraps=rl.acquire_complete_token
    ) as spy:
        await _complete(service, token, "wrong")
    ttl = spy.call_args.args[1]
    assert 5 * 86400 < ttl <= 6 * 86400


@pytest.mark.asyncio
async def test_sixth_attempt_resource_exhausted_even_with_right_password(
    service, mails
):
    user = _solo(service)
    token = _recovery(service, user)
    for _ in range(5):
        _, code = await _complete(service, token, "wrong")
        assert code == grpc.StatusCode.UNAUTHENTICATED
    resp, code = await _complete(service, token, PW)
    assert code == grpc.StatusCode.RESOURCE_EXHAUSTED and resp.success is False
    with service.session_factory() as db:
        assert db.get(User, user.id).totp_enabled_at is not None
    mails[1].assert_not_called()


@pytest.mark.asyncio
async def test_complete_ip_cap_is_resource_exhausted(service, mails):
    for _ in range(rl.COMPLETE_IP_LIMIT):
        _, code = await _complete(service, "aegis_rec_unknown")
        assert code == grpc.StatusCode.NOT_FOUND
    _, code = await _complete(service, "aegis_rec_unknown")
    assert code == grpc.StatusCode.RESOURCE_EXHAUSTED


@pytest.mark.asyncio
async def test_complete_success_wipes_totp_passkeys_codes_revokes_sessions_and_refresh_tokens(
    service, mails, fake_redis
):
    user = _solo(service, passkeys=2)
    other = _solo(service, passkeys=1)
    token = _recovery(service, user)
    await _complete(service, token, "wrong")
    resp, code = await _complete(service, token)
    assert code is None and resp.success is True
    with service.session_factory() as db:
        u = db.get(User, user.id)
        assert u.totp_secret_encrypted is None
        assert u.totp_enabled_at is None
        assert u.totp_last_used_step is None
        assert db.query(WebauthnCredential).filter_by(user_id=user.id).count() == 0
        assert db.query(RecoveryCode).filter_by(user_id=user.id).count() == 0
        assert (
            db.query(UserSession).filter_by(user_id=user.id, revoked_at=None).count()
            == 0
        )
        assert (
            db.query(RefreshToken).filter_by(user_id=user.id, revoked=False).count()
            == 0
        )
        row = (
            db.query(SecurityRecoveryRequest)
            .filter_by(token_hash=hash_token(token))
            .one()
        )
        assert row.completed_at is not None
        # another user is untouched
        assert db.query(WebauthnCredential).filter_by(user_id=other.id).count() == 1
        assert db.get(User, other.id).totp_enabled_at is not None
        assert (
            db.query(RefreshToken).filter_by(user_id=other.id, revoked=True).count()
            == 0
        )
    (audit,) = _audits(service, "security.recovery_completed")
    assert audit.user_id == user.id
    mails[1].assert_called_once()
    assert mails[1].call_args.kwargs["to"] == user.email
    assert f"recovery-complete-token:{hash_token(token)}" not in fake_redis.data


@pytest.mark.asyncio
async def test_complete_revokes_sessions_with_security_recovery_reason(service, mails):
    user = _solo(service)
    token = _recovery(service, user)
    with patch.object(AuthService, "_revoke_sessions_sync", return_value=2) as revoke:
        await _complete(service, token)
    assert revoke.call_args.args[-1] == "security_recovery"


@pytest.mark.asyncio
async def test_complete_refused_for_cancelled_replaced_expired_completed_and_inactive(
    service, mails
):
    now = datetime.now(timezone.utc)
    user = _solo(service)
    cancelled = _recovery(service, user, cancelled_at=now)
    expired = _recovery(
        service, user, executable_in=timedelta(days=-8), expires_at=now - timedelta(1)
    )
    completed = _recovery(service, user, completed_at=now)
    replaced = _recovery(service, user)
    with service.session_factory() as db:
        db.query(SecurityRecoveryRequest).filter_by(
            token_hash=hash_token(replaced)
        ).one().cancelled_at = now
        db.commit()
    for token in (cancelled, expired, completed, replaced):
        resp, code = await _complete(service, token)
        assert code == grpc.StatusCode.NOT_FOUND and resp.success is False
    resp, code = await _complete(service, "aegis_rec_unknown")
    assert code == grpc.StatusCode.NOT_FOUND
    with service.session_factory() as db:
        assert db.get(User, user.id).totp_enabled_at is not None
        assert db.query(RecoveryCode).filter_by(user_id=user.id).count() == 10

    inactive = _solo(service, active=False)
    token = _recovery(service, inactive)
    resp, code = await _complete(service, token)
    assert code == grpc.StatusCode.NOT_FOUND
    with service.session_factory() as db:
        assert db.get(User, inactive.id).totp_enabled_at is not None
    mails[1].assert_not_called()


@pytest.mark.asyncio
async def test_concurrent_completion_only_one_wins(service, mails):
    user = _solo(service)
    token = _recovery(service, user)
    first = service._complete_recovery_db_sync(token, PW, IP)
    second = service._complete_recovery_db_sync(token, PW, IP)
    assert first[0] == AuthErrorCode.SUCCESS
    assert second[0] == AuthErrorCode.NOT_FOUND
    assert len(_audits(service, "security.recovery_completed")) == 1

    # The user row is locked and the request re-read under that lock.
    user2 = _solo(service)
    token2 = _recovery(service, user2)
    original = Query.with_for_update
    calls = []

    def spy(self, *a, **kw):
        calls.append(self.column_descriptions[0]["entity"])
        return original(self, *a, **kw)

    with patch.object(Query, "with_for_update", spy):
        assert service._complete_recovery_db_sync(token2, PW, IP)[0] == (
            AuthErrorCode.SUCCESS
        )
    assert User in calls


@pytest.mark.asyncio
async def test_email_failure_does_not_undo_completion(service, mails):
    user = _solo(service)
    token = _recovery(service, user)
    mails[1].side_effect = RuntimeError("smtp down")
    resp, code = await _complete(service, token)
    assert code is None and resp.success is True
    with service.session_factory() as db:
        assert db.get(User, user.id).totp_enabled_at is None


@pytest.mark.asyncio
async def test_failures_do_not_log_token_or_password(service, mails, caplog):
    caplog.set_level(logging.DEBUG)
    user = _solo(service, email="leak@b.com")
    token = _recovery(service, user)
    pw = "wrong-pw-xyz"
    await _complete(service, token, pw)
    await _get(service, token)
    await _cancel(service, token)
    await _request(service, "leak@b.com")
    mails[0].side_effect = RuntimeError("boom")
    await _request(service, "leak@b.com")
    with patch("services.totp_rate_limit._redis_client", side_effect=OSError("down")):
        await _complete(service, token, pw)
        await _request(service, "leak@b.com")
    with patch.object(
        AuthService, "_revoke_sessions_sync", side_effect=RuntimeError("db")
    ):
        await _complete(service, token, PW)
    for secret in (token, pw, PW, "JBSWY3DPEHPK3PXP", "leak@b.com"):
        assert secret not in caplog.text


def test_recovery_methods_are_public_and_cancel_mine_is_not():
    from grpc_services.interceptors import AuthInterceptor

    pub = AuthInterceptor._PUBLIC_METHODS
    for m in (
        "RequestSecurityRecovery",
        "GetSecurityRecovery",
        "CancelSecurityRecovery",
        "CompleteSecurityRecovery",
    ):
        assert f"/aegis.v2.AuthService/{m}" in pub
    assert "/aegis.v2.AuthService/CancelMySecurityRecovery" not in pub


# ------------------------------------------------------- review hardening


@pytest.mark.asyncio
async def test_rerequest_keeps_oldest_active_executable_at(service, mails):
    user = _solo(service, email="a@b.com")
    old = _recovery(service, user, executable_in=timedelta(hours=10))
    old_exec = _aware(_rows(service)[0].executable_at)
    await _request(service, "a@b.com")
    await _request(service, "a@b.com")
    rows = _rows(service)
    active = [r for r in rows if r.cancelled_at is None]
    assert len(active) == 1
    assert _aware(active[0].executable_at) == old_exec
    assert active[0].token_hash != hash_token(old)
    # expires_at is still request + 7 days
    assert abs(
        (_aware(active[0].expires_at) - _aware(active[0].created_at))
        - timedelta(days=7)
    ) < timedelta(seconds=1)
    # the mail carries the inherited date
    assert _aware(mails[0].call_args.kwargs["executable_at"]) == old_exec


@pytest.mark.asyncio
async def test_rerequest_ignores_cancelled_completed_and_expired_for_the_date(
    service, mails
):
    now = datetime.now(timezone.utc)
    user = _solo(service, email="a@b.com")
    _recovery(service, user, executable_in=timedelta(hours=1), cancelled_at=now)
    _recovery(service, user, executable_in=timedelta(hours=2), completed_at=now)
    _recovery(
        service, user, executable_in=timedelta(days=-8), expires_at=now - timedelta(1)
    )
    await _request(service, "a@b.com")
    new = [
        r for r in _rows(service) if r.cancelled_at is None and r.completed_at is None
    ]
    assert len(new) == 1
    fresh = max(new, key=lambda r: _aware(r.created_at))
    assert abs((_aware(fresh.executable_at) - now) - timedelta(hours=72)) < timedelta(
        seconds=10
    )


@pytest.mark.asyncio
async def test_calls_before_the_delay_do_not_consume_attempts(
    service, mails, fake_redis
):
    user = _solo(service)
    pending = _recovery(service, user, executable_in=timedelta(hours=5))
    for _ in range(10):
        _, code = await _complete(service, pending, "wrong")
        assert code == grpc.StatusCode.FAILED_PRECONDITION
    assert f"recovery-complete-token:{hash_token(pending)}" not in fake_redis.data
    # invalid states do not burn attempts either
    cancelled = _recovery(service, user, cancelled_at=datetime.now(timezone.utc))
    _, code = await _complete(service, cancelled, "wrong")
    assert code == grpc.StatusCode.NOT_FOUND
    assert f"recovery-complete-token:{hash_token(cancelled)}" not in fake_redis.data


@pytest.mark.asyncio
async def test_five_wrong_passwords_after_the_delay_still_lock(service, mails):
    user = _solo(service)
    token = _recovery(service, user, executable_in=timedelta(hours=-1))
    for _ in range(5):
        _, code = await _complete(service, token, "wrong")
        assert code == grpc.StatusCode.UNAUTHENTICATED
    _, code = await _complete(service, token, PW)
    assert code == grpc.StatusCode.RESOURCE_EXHAUSTED


@pytest.mark.asyncio
async def test_redis_down_at_the_attempt_counter_is_unavailable(service, mails):
    user = _solo(service)
    token = _recovery(service, user)
    with patch.object(
        rl, "acquire_complete_token", side_effect=rl.ThrottleUnavailable()
    ):
        _, code = await _complete(service, token)
    assert code == grpc.StatusCode.UNAVAILABLE
    with service.session_factory() as db:
        assert db.get(User, user.id).totp_enabled_at is not None


@pytest.mark.asyncio
async def test_email_throttle_key_is_normalized(service, mails, fake_redis):
    for variant in ("a@b.com", " A@B.COM ", "Ａ@b.com", "a@b.com　"):
        await _request(service, variant)
    keys = [k for k in fake_redis.data if k.startswith("recovery-request-email:")]
    assert keys == ["recovery-request-email:a@b.com"]


@pytest.mark.asyncio
async def test_complete_refused_if_account_became_managed(service, mails):
    user = _solo(service)
    token = _recovery(service, user)
    ws = Workspace(id=uuid.uuid4(), name="Acme", visibility="shared")
    boss = _solo(service, totp=False)
    with service.session_factory() as db:
        ws.owner_id = boss.id
        db.add(ws)
        db.flush()
        db.add(
            WorkspaceMembership(
                user_id=user.id, workspace_id=ws.id, role=UserRole.viewer
            )
        )
        # becomes managed: its private workspace is gone
        db.query(Workspace).filter_by(owner_id=user.id).delete()
        db.commit()
    _, code = await _complete(service, token)
    assert code == grpc.StatusCode.NOT_FOUND
    with service.session_factory() as db:
        assert db.get(User, user.id).totp_enabled_at is not None


@pytest.mark.asyncio
async def test_complete_deletes_only_the_users_trusted_devices(service, mails):
    user = _solo(service)
    other = _solo(service)
    with service.session_factory() as db:
        db.add(TrustedDevice(user_id=user.id, token_hash="u1"))
        db.add(TrustedDevice(user_id=user.id, token_hash="u2"))
        db.add(TrustedDevice(user_id=other.id, token_hash="x1"))
        db.commit()
    token = _recovery(service, user)
    # a failed attempt (wrong password) must not wipe anything
    await _complete(service, token, "wrong")
    with service.session_factory() as db:
        assert db.query(TrustedDevice).filter_by(user_id=user.id).count() == 2
    resp, code = await _complete(service, token)
    assert code is None and resp.success is True
    with service.session_factory() as db:
        assert db.query(TrustedDevice).filter_by(user_id=user.id).count() == 0
        assert db.query(TrustedDevice).filter_by(user_id=other.id).count() == 1
