import uuid
from datetime import datetime, timedelta
from unittest.mock import MagicMock, patch

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import aegis.v2.auth_pb2 as auth_pb2
from grpc_services.auth import AuthService
from models import Base
from models.audit_log import AuditLog

BASE = datetime(2026, 1, 1, 12, 0, 0)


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


def _log(service, user_id, action, minutes=0, **kw):
    with service.session_factory() as db:
        row = AuditLog(
            id=uuid.uuid4(),
            user_id=user_id,
            action=action,
            timestamp=BASE + timedelta(minutes=minutes),
            ip_address=kw.pop("ip_address", "203.0.113.7"),
            details=kw.pop("details", {"secret": "do-not-leak"}),
            **kw,
        )
        db.add(row)
        db.commit()
        return str(row.id)


async def _list(service, user_id, limit=0, offset=0):
    identity = {
        "user_id": str(user_id),
        "workspace_id": str(uuid.uuid4()),
        "role": "owner",
    }
    with patch("grpc_services.utils.get_identity", return_value=identity):
        return await service.ListMyActivity(
            auth_pb2.ListMyActivityRequest(limit=limit, offset=offset), MagicMock()
        )


@pytest.mark.asyncio
async def test_only_own_rows(service):
    me, other = uuid.uuid4(), uuid.uuid4()
    mine = _log(service, me, "login.success")
    _log(service, other, "login.success", minutes=1)
    resp = await _list(service, me)
    assert [e.id for e in resp.entries] == [mine]
    assert resp.total == 1
    assert resp.entries[0].actor_is_me is True


@pytest.mark.asyncio
async def test_non_whitelisted_actions_hidden(service):
    me = uuid.uuid4()
    _log(service, me, "START_SCAN")
    _log(service, me, "UPDATE_USER_ROLE")
    _log(service, me, "loginx.fake")
    kept = [
        _log(service, me, a, minutes=i + 1)
        for i, a in enumerate(
            [
                "login.failed",
                "totp.enabled",
                "passkey.registered",
                "password.changed",
                "security.recovery_completed",
                "session.revoked",
            ]
        )
    ]
    resp = await _list(service, me)
    assert {e.id for e in resp.entries} == set(kept)
    assert resp.total == 6


@pytest.mark.asyncio
async def test_limit_default_and_cap(service):
    me = uuid.uuid4()
    for i in range(60):
        _log(service, me, "login.success", minutes=i)
    assert len((await _list(service, me, limit=0)).entries) == 20
    assert len((await _list(service, me, limit=500)).entries) == 50
    assert len((await _list(service, me, limit=5)).entries) == 5
    assert (await _list(service, me, limit=5)).total == 60


@pytest.mark.asyncio
async def test_offset_beyond_total(service):
    me = uuid.uuid4()
    _log(service, me, "login.success")
    _log(service, me, "login.failed", minutes=1)
    resp = await _list(service, me, offset=100)
    assert list(resp.entries) == []
    assert resp.total == 2


@pytest.mark.asyncio
async def test_ordering_desc(service):
    me = uuid.uuid4()
    old = _log(service, me, "login.success", minutes=0)
    new = _log(service, me, "login.failed", minutes=10)
    mid = _log(service, me, "totp.enabled", minutes=5)
    resp = await _list(service, me)
    assert [e.id for e in resp.entries] == [new, mid, old]
    assert resp.entries[0].timestamp.ToDatetime() == BASE + timedelta(minutes=10)


@pytest.mark.asyncio
async def test_reset_by_owner_flags(service):
    owner, member, third = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    row = _log(
        service,
        owner,
        "security.reset_by_owner",
        target_type="user",
        target_id=str(member),
    )
    owner_view = await _list(service, owner)
    member_view = await _list(service, member)
    third_view = await _list(service, third)
    assert [(e.id, e.actor_is_me) for e in owner_view.entries] == [(row, True)]
    assert [(e.id, e.actor_is_me) for e in member_view.entries] == [(row, False)]
    assert list(third_view.entries) == []


@pytest.mark.asyncio
async def test_target_only_sees_reset_by_owner_not_other_actions(service):
    owner, member = uuid.uuid4(), uuid.uuid4()
    _log(service, owner, "totp.disabled", target_type="user", target_id=str(member))
    _log(service, owner, "session.revoked", target_type="user", target_id=str(member))
    _log(
        service,
        owner,
        "security.reset_by_owner",
        target_type="workspace",
        target_id=str(member),
    )
    assert list((await _list(service, member)).entries) == []


@pytest.mark.asyncio
async def test_response_has_no_details_and_missing_ip(service):
    me = uuid.uuid4()
    _log(service, me, "login.failed", ip_address=None)
    resp = await _list(service, me)
    entry = resp.entries[0]
    assert entry.ip_address == ""
    assert "do-not-leak" not in str(resp)
    assert {f.name for f in entry.DESCRIPTOR.fields} == {
        "id",
        "action",
        "ip_address",
        "timestamp",
        "actor_is_me",
    }


@pytest.mark.asyncio
async def test_reset_target_never_sees_owner_ip(service):
    owner, member = uuid.uuid4(), uuid.uuid4()
    _log(
        service,
        owner,
        "security.reset_by_owner",
        target_type="user",
        target_id=str(member),
        ip_address="198.51.100.9",
    )
    owner_view = await _list(service, owner)
    member_view = await _list(service, member)
    assert owner_view.entries[0].ip_address == "198.51.100.9"
    assert member_view.entries[0].ip_address == ""
    assert "198.51.100.9" not in str(member_view)
