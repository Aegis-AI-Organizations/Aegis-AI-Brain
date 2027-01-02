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
import aegis.v2.company_pb2 as company_pb2
from grpc_services.auth import AuthService
from grpc_services.workspace import WorkspaceService
from models import Base
from models.audit_log import AuditLog
from models.recovery_code import RecoveryCode
from models.refresh_token import RefreshToken
from models.user import User, UserRole
from models.trusted_device import TrustedDevice
from models.user_session import UserSession
from models.webauthn_credential import WebauthnCredential
from models.workspace import Workspace
from models.workspace_membership import WorkspaceMembership
from services import owner_reset_rate_limit as rl
from utils.auth_utils import hash_password
from utils.totp_crypto import encrypt_secret

OWNER_PW = "owner-secret-pw"
MEMBER_PW = "member-secret-pw"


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
def _fake_redis():
    fake = _FakeRedis()
    with (
        patch("services.totp_rate_limit._redis_client", return_value=fake),
        patch("grpc_services.auth.mark_session_revoked"),
    ):
        yield fake


@pytest.fixture
def email_mock():
    with patch("grpc_services.auth.send_security_reset_email") as m:
        m.return_value = True
        yield m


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


def _user(service, workspace_id, role=UserRole.viewer, password=MEMBER_PW, name="M"):
    user = User(
        id=uuid.uuid4(),
        name=name,
        email=f"{uuid.uuid4().hex[:8]}@b.com",
        password_hash=hash_password(password),
        is_active=True,
        role=role,
        workspace_id=workspace_id,
    )
    with service.session_factory() as db:
        db.add(user)
        db.commit()
    return user


def _workspace(service, owner_id=None, visibility="shared"):
    ws = Workspace(id=uuid.uuid4(), name="Acme", visibility=visibility)
    with service.session_factory() as db:
        db.add(ws)
        db.commit()
    return ws


def _setup(service):
    """Shared workspace with an owner and a managed, fully-secured member."""
    ws = _workspace(service)
    owner = _user(service, ws.id, UserRole.owner, OWNER_PW, "Owner")
    member = _user(service, ws.id, UserRole.viewer, MEMBER_PW, "Mem")
    with service.session_factory() as db:
        db.get(Workspace, ws.id).owner_id = owner.id
        db.add(
            WorkspaceMembership(
                user_id=owner.id, workspace_id=ws.id, role=UserRole.owner
            )
        )
        db.add(
            WorkspaceMembership(
                user_id=member.id, workspace_id=ws.id, role=UserRole.viewer
            )
        )
        m = db.get(User, member.id)
        m.totp_secret_encrypted = encrypt_secret("JBSWY3DPEHPK3PXP")
        m.totp_enabled_at = datetime.now(timezone.utc)
        m.totp_last_used_step = 123
        for i in range(2):
            db.add(
                WebauthnCredential(
                    user_id=member.id,
                    credential_id=uuid.uuid4().hex,
                    public_key=b"k",
                    name=f"K{i}",
                )
            )
        for i in range(10):
            db.add(RecoveryCode(user_id=member.id, code_hash=f"h{i}"))
        for _ in range(2):
            s = UserSession(user_id=member.id)
            db.add(s)
            db.flush()
            db.add(
                RefreshToken(
                    user_id=member.id,
                    token_hash=uuid.uuid4().hex,
                    expires_at=datetime.now(timezone.utc) + timedelta(days=1),
                    session_id=s.id,
                )
            )
        db.add(
            RefreshToken(
                user_id=member.id,
                token_hash=uuid.uuid4().hex,
                expires_at=datetime.now(timezone.utc) + timedelta(days=1),
            )
        )
        db.commit()
    return ws, owner, member


async def _reset(service, caller, ws, target_id, password=OWNER_PW, role="owner"):
    context = MagicMock()
    context.invocation_metadata.return_value = (("client-ip", "203.0.113.9"),)
    identity = {
        "user_id": str(caller.id),
        "workspace_id": str(ws.id),
        "role": role,
    }
    with patch("grpc_services.utils.get_identity", return_value=identity):
        resp = await service.ResetMemberSecurity(
            auth_pb2.ResetMemberSecurityRequest(
                user_id=str(target_id), owner_password=password
            ),
            context,
        )
    code = context.set_code.call_args.args[0] if context.set_code.called else None
    details = (
        context.set_details.call_args.args[0] if context.set_details.called else None
    )
    return resp, code, details


def _assert_untouched(service, member):
    with service.session_factory() as db:
        u = db.get(User, member.id)
        assert u.totp_secret_encrypted is not None
        assert u.totp_enabled_at is not None
        assert u.totp_last_used_step == 123
        assert db.query(WebauthnCredential).filter_by(user_id=member.id).count() == 2
        assert db.query(RecoveryCode).filter_by(user_id=member.id).count() == 10
        assert (
            db.query(UserSession).filter_by(user_id=member.id, revoked_at=None).count()
            == 2
        )
        assert (
            db.query(RefreshToken).filter_by(user_id=member.id, revoked=True).count()
            == 0
        )
        assert (
            db.query(AuditLog).filter_by(action="security.reset_by_owner").count() == 0
        )


@pytest.mark.asyncio
async def test_owner_resets_member_security(service, email_mock):
    ws, owner, member = _setup(service)
    with service.session_factory() as db:
        old_hash = db.get(User, member.id).password_hash
    resp, code, _ = await _reset(service, owner, ws, member.id)
    assert resp.success is True and code is None
    with service.session_factory() as db:
        u = db.get(User, member.id)
        assert u.totp_secret_encrypted is None
        assert u.totp_enabled_at is None
        assert u.totp_last_used_step is None
        assert u.password_hash == old_hash
        assert db.query(WebauthnCredential).filter_by(user_id=member.id).count() == 0
        assert db.query(RecoveryCode).filter_by(user_id=member.id).count() == 0
        sessions = db.query(UserSession).filter_by(user_id=member.id).all()
        assert len(sessions) == 2
        assert all(
            s.revoked_at and s.revoke_reason == "security_reset" for s in sessions
        )
        assert (
            db.query(RefreshToken).filter_by(user_id=member.id, revoked=False).count()
            == 0
        )
        logs = db.query(AuditLog).filter_by(action="security.reset_by_owner").all()
        assert len(logs) == 1
        log = logs[0]
        assert log.user_id == owner.id
        assert log.target_type == "user"
        assert log.target_id == str(member.id)
        assert log.workspace_id == ws.id
        assert log.ip_address == "203.0.113.9"
    email_mock.assert_called_once()
    assert email_mock.call_args.kwargs["to"] == member.email
    assert email_mock.call_args.kwargs["workspace_name"] == "Acme"


@pytest.mark.asyncio
async def test_wrong_owner_password_changes_nothing(service, email_mock, _fake_redis):
    ws, owner, member = _setup(service)
    resp, code, _ = await _reset(service, owner, ws, member.id, password="nope")
    assert code == grpc.StatusCode.UNAUTHENTICATED
    assert resp.success is False
    _assert_untouched(service, member)
    assert _fake_redis.data[f"owner-reset-attempts:{owner.id}"] == 1
    email_mock.assert_not_called()


@pytest.mark.asyncio
async def test_sixth_attempt_is_rate_limited_even_with_correct_password(
    service, email_mock
):
    ws, owner, member = _setup(service)
    for _ in range(rl.LIMIT):
        _, code, _ = await _reset(service, owner, ws, member.id, password="nope")
        assert code == grpc.StatusCode.UNAUTHENTICATED
    resp, code, _ = await _reset(service, owner, ws, member.id)
    assert code == grpc.StatusCode.RESOURCE_EXHAUSTED
    assert resp.success is False
    _assert_untouched(service, member)


@pytest.mark.asyncio
async def test_success_resets_failure_counter(service, email_mock, _fake_redis):
    ws, owner, member = _setup(service)
    await _reset(service, owner, ws, member.id, password="nope")
    await _reset(service, owner, ws, member.id)
    assert f"owner-reset-attempts:{owner.id}" not in _fake_redis.data


@pytest.mark.asyncio
async def test_redis_down_is_unavailable(service, email_mock):
    ws, owner, member = _setup(service)
    with patch("services.totp_rate_limit._redis_client", side_effect=OSError("down")):
        resp, code, _ = await _reset(service, owner, ws, member.id)
    assert code == grpc.StatusCode.UNAVAILABLE
    assert resp.success is False
    _assert_untouched(service, member)


@pytest.mark.asyncio
async def test_non_owner_is_permission_denied(service, email_mock):
    ws, owner, member = _setup(service)
    other = _user(service, ws.id)
    with service.session_factory() as db:
        db.add(
            WorkspaceMembership(
                user_id=other.id, workspace_id=ws.id, role=UserRole.operateur
            )
        )
        db.commit()
    resp, code, _ = await _reset(
        service, other, ws, member.id, password=MEMBER_PW, role="operateur"
    )
    assert code == grpc.StatusCode.PERMISSION_DENIED
    _assert_untouched(service, member)


@pytest.mark.asyncio
async def test_private_workspace_is_permission_denied(service, email_mock):
    ws, owner, member = _setup(service)
    with service.session_factory() as db:
        db.get(Workspace, ws.id).visibility = "private"
        db.commit()
    resp, code, _ = await _reset(service, owner, ws, member.id)
    assert code == grpc.StatusCode.PERMISSION_DENIED
    _assert_untouched(service, member)


@pytest.mark.asyncio
async def test_cannot_reset_self(service, email_mock):
    ws, owner, member = _setup(service)
    with service.session_factory() as db:
        o = db.get(User, owner.id)
        o.totp_secret_encrypted = encrypt_secret("JBSWY3DPEHPK3PXP")
        db.commit()
    resp, code, _ = await _reset(service, owner, ws, owner.id)
    assert code == grpc.StatusCode.FAILED_PRECONDITION
    with service.session_factory() as db:
        assert db.get(User, owner.id).totp_secret_encrypted is not None
    email_mock.assert_not_called()


@pytest.mark.asyncio
async def test_cannot_reset_other_owner(service, email_mock):
    ws, owner, member = _setup(service)
    co = _user(service, ws.id, UserRole.owner, "x", "Co")
    with service.session_factory() as db:
        db.add(
            WorkspaceMembership(user_id=co.id, workspace_id=ws.id, role=UserRole.owner)
        )
        db.get(User, co.id).totp_secret_encrypted = encrypt_secret("JBSWY3DPEHPK3PXP")
        db.commit()
    _, code, _ = await _reset(service, owner, ws, co.id)
    assert code in (grpc.StatusCode.FAILED_PRECONDITION, grpc.StatusCode.NOT_FOUND)
    with service.session_factory() as db:
        assert db.get(User, co.id).totp_secret_encrypted is not None
        assert (
            db.query(AuditLog).filter_by(action="security.reset_by_owner").count() == 0
        )


def _make_independent(service, user):
    """Self-registered accounts own a private workspace."""
    with service.session_factory() as db:
        db.add(
            Workspace(
                id=uuid.uuid4(), name="Mine", visibility="private", owner_id=user.id
            )
        )
        db.commit()


@pytest.mark.asyncio
async def test_independent_user_joined_and_switched_is_not_found(service, email_mock):
    ws, owner, member = _setup(service)
    _make_independent(service, member)
    with service.session_factory() as db:  # SwitchWorkspace sets the active one
        db.get(User, member.id).workspace_id = ws.id
        db.commit()
    resp, code, _ = await _reset(service, owner, ws, member.id)
    assert code == grpc.StatusCode.NOT_FOUND
    _assert_untouched(service, member)
    email_mock.assert_not_called()


@pytest.mark.asyncio
async def test_managed_user_stays_eligible_after_switching_away_and_back(
    service, email_mock
):
    ws, owner, member = _setup(service)
    with service.session_factory() as db:
        db.get(User, member.id).workspace_id = _workspace(service).id
        db.commit()
    with service.session_factory() as db:
        db.get(User, member.id).workspace_id = ws.id
        db.commit()
    resp, code, _ = await _reset(service, owner, ws, member.id)
    assert resp.success is True and code is None


@pytest.mark.asyncio
async def test_managed_user_eligible_while_active_workspace_is_elsewhere(
    service, email_mock
):
    ws, owner, member = _setup(service)
    with service.session_factory() as db:
        db.get(User, member.id).workspace_id = _workspace(service).id
        db.commit()
    resp, code, _ = await _reset(service, owner, ws, member.id)
    assert resp.success is True and code is None


@pytest.mark.asyncio
async def test_unknown_and_out_of_workspace_are_indistinguishable(service, email_mock):
    ws, owner, member = _setup(service)
    stranger = _user(service, _workspace(service).id)
    _, c1, d1 = await _reset(service, owner, ws, uuid.uuid4())
    _, c2, d2 = await _reset(service, owner, ws, stranger.id)
    assert c1 == c2 == grpc.StatusCode.NOT_FOUND
    assert d1 == d2


@pytest.mark.asyncio
async def test_independent_member_matches_unknown(service, email_mock):
    ws, owner, member = _setup(service)
    _make_independent(service, member)
    _, c1, d1 = await _reset(service, owner, ws, member.id)
    _, c2, d2 = await _reset(service, owner, ws, uuid.uuid4())
    assert (c1, d1) == (c2, d2)


@pytest.mark.asyncio
async def test_invalid_user_id_is_invalid_argument(service, email_mock):
    ws, owner, member = _setup(service)
    resp, code, _ = await _reset(service, owner, ws, "not-a-uuid")
    assert code == grpc.StatusCode.INVALID_ARGUMENT
    assert resp.success is False


@pytest.mark.asyncio
async def test_email_failure_does_not_undo_reset(service, email_mock):
    ws, owner, member = _setup(service)
    email_mock.side_effect = RuntimeError("smtp boom")
    resp, code, _ = await _reset(service, owner, ws, member.id)
    assert resp.success is True and code is None
    with service.session_factory() as db:
        assert db.get(User, member.id).totp_secret_encrypted is None
        assert db.query(WebauthnCredential).filter_by(user_id=member.id).count() == 0


@pytest.mark.asyncio
async def test_email_disabled_is_fine(service, email_mock):
    ws, owner, member = _setup(service)
    email_mock.return_value = False
    resp, code, _ = await _reset(service, owner, ws, member.id)
    assert resp.success is True and code is None
    with service.session_factory() as db:
        assert db.get(User, member.id).totp_enabled_at is None


@pytest.mark.asyncio
async def test_user_row_is_locked_for_update(service, email_mock):
    ws, owner, member = _setup(service)
    original = Query.with_for_update
    calls = []

    def spy(self, *a, **kw):
        calls.append(self.column_descriptions[0]["entity"])
        return original(self, *a, **kw)

    with patch.object(Query, "with_for_update", spy):
        resp, _, _ = await _reset(service, owner, ws, member.id)
    assert resp.success is True
    assert User in calls and Workspace in calls


@pytest.mark.asyncio
async def test_failures_do_not_log_password(service, email_mock, caplog):
    ws, owner, member = _setup(service)
    caplog.set_level(logging.DEBUG)
    await _reset(service, owner, ws, member.id, password="wrong-pw-xyz")
    await _reset(service, owner, ws, uuid.uuid4(), password=OWNER_PW)
    await _reset(service, owner, ws, member.id, password=OWNER_PW)
    with patch("services.totp_rate_limit._redis_client", side_effect=OSError("down")):
        await _reset(service, owner, ws, member.id, password="wrong-pw-xyz")
    text = caplog.text
    for secret in (
        "wrong-pw-xyz",
        OWNER_PW,
        MEMBER_PW,
        member.email,
        "JBSWY3DPEHPK3PXP",
    ):
        assert secret not in text


@pytest.mark.asyncio
async def test_workspace_member_security_resettable_flag(service):
    ws, owner, member = _setup(service)
    indep = _user(service, ws.id)  # joined and switched to ws
    _make_independent(service, indep)
    away = _user(service, _workspace(service).id)  # managed, active elsewhere
    with service.session_factory() as db:
        for u in (indep, away):
            db.add(
                WorkspaceMembership(
                    user_id=u.id, workspace_id=ws.id, role=UserRole.viewer
                )
            )
        db.commit()
    wsvc = WorkspaceService(email_service=MagicMock())
    wsvc._session_factory = service._session_factory
    context = MagicMock()
    identity = {"user_id": str(owner.id), "workspace_id": str(ws.id), "role": "owner"}
    with patch("grpc_services.utils.get_identity", return_value=identity):
        resp = await wsvc.ListWorkspaceMembers(
            company_pb2.ListWorkspaceMembersRequest(), context
        )
    flags = {m.user_id: m.security_resettable for m in resp.members}
    assert flags[str(owner.id)] is False
    assert flags[str(member.id)] is True
    assert flags[str(indep.id)] is False
    assert flags[str(away.id)] is True


@pytest.mark.asyncio
async def test_attempts_over_limit_never_reach_password_check(service, email_mock):
    ws, owner, member = _setup(service)
    with patch(
        "grpc_services.auth.verify_password", side_effect=lambda *a: False
    ) as spy:
        results = [
            await _reset(service, owner, ws, member.id, password="x")
            for _ in range(rl.LIMIT + 4)
        ]
    assert spy.call_count == rl.LIMIT
    codes = [c for _, c, _ in results]
    assert codes[: rl.LIMIT] == [grpc.StatusCode.UNAUTHENTICATED] * rl.LIMIT
    assert codes[rl.LIMIT :] == [grpc.StatusCode.RESOURCE_EXHAUSTED] * 4


@pytest.mark.asyncio
async def test_invalid_target_with_right_password_does_not_clear_counter(
    service, email_mock, _fake_redis
):
    ws, owner, member = _setup(service)
    await _reset(service, owner, ws, member.id, password="nope")
    await _reset(service, owner, ws, owner.id)  # self: FAILED_PRECONDITION
    await _reset(service, owner, ws, uuid.uuid4())  # NOT_FOUND
    assert _fake_redis.data[f"owner-reset-attempts:{owner.id}"] == 3


@pytest.mark.asyncio
async def test_redis_down_on_final_reset_does_not_undo_reset(service, email_mock):
    ws, owner, member = _setup(service)
    with patch("grpc_services.auth.owner_reset_rate_limit.reset") as r:
        r.side_effect = rl.ThrottleUnavailable()
        resp, code, _ = await _reset(service, owner, ws, member.id)
    assert resp.success is True and code is None


@pytest.mark.asyncio
async def test_missing_name_does_not_greet_none(service, email_mock):
    ws, owner, member = _setup(service)
    with service.session_factory() as db:
        db.get(User, member.id).name = None
        db.commit()
    resp, code, _ = await _reset(service, owner, ws, member.id)
    assert resp.success is True
    sent = email_mock.call_args.kwargs
    assert sent["user_name"] in ("", member.email.split("@")[0])
    from utils.email_utils import render_security_reset_email

    for name in (None, "", "   "):
        _, html, text = render_security_reset_email(
            user_name=name, workspace_name="Acme", reset_at=datetime.now(timezone.utc)
        )
        assert "None" not in html and "None" not in text


def test_security_reset_email_content():
    from utils.email_utils import render_security_reset_email

    when = datetime(2026, 12, 30, 14, 5, tzinfo=timezone.utc)
    subject, html, text = render_security_reset_email(
        user_name="Mem", workspace_name="Acme", reset_at=when
    )
    assert "Acme" in text and "2026-12-30 14:05 UTC" in text
    assert "Me connecter" in html
    assert "mot de passe" in text and "support" in text


@pytest.mark.asyncio
async def test_owner_reset_deletes_only_the_members_trusted_devices(
    service, email_mock
):
    ws, owner, member = _setup(service)
    with service.session_factory() as db:
        db.add(TrustedDevice(user_id=member.id, token_hash="m1"))
        db.add(TrustedDevice(user_id=member.id, token_hash="m2"))
        db.add(TrustedDevice(user_id=owner.id, token_hash="o1"))
        db.commit()
    resp, code, _ = await _reset(service, owner, ws, member.id)
    assert resp.success is True and code is None
    with service.session_factory() as db:
        assert db.query(TrustedDevice).filter_by(user_id=member.id).count() == 0
        assert db.query(TrustedDevice).filter_by(user_id=owner.id).count() == 1
