import json
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from aegis.v2 import notification_pb2
import grpc_services.notifications as notif_grpc
from grpc_services.notifications import NotificationService
from grpc_services.utils import verified_identity
from models import (
    Base,
    Notification,
    User,
    UserRole,
    Workspace,
    WorkspaceInvitation,
    WorkspaceMembership,
)
from services.notifications import notify_users, notify_workspace_members


@pytest.fixture
def factory():
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    yield sessionmaker(engine, expire_on_commit=False)
    engine.dispose()


def _now():
    return datetime.now(timezone.utc)


def seed(factory):
    """user u (member of w1 and w2, active w1), other user o, plus workspace w3."""
    with factory() as db:
        u = User(name="U", email="u@x.io", password_hash="h", role=UserRole.owner)
        o = User(name="O", email="o@x.io", password_hash="h", role=UserRole.owner)
        db.add_all([u, o])
        db.flush()
        ws = []
        for n in ("w1", "w2", "w3"):
            w = Workspace(name=n, owner_id=o.id, visibility="shared", token_balance=0)
            db.add(w)
            ws.append(w)
        db.flush()
        for w in ws[:2]:
            db.add(
                WorkspaceMembership(
                    user_id=u.id, workspace_id=w.id, role=UserRole.owner
                )
            )
        db.add(
            WorkspaceMembership(
                user_id=o.id, workspace_id=ws[0].id, role=UserRole.owner
            )
        )
        db.commit()
        return u.id, o.id, [w.id for w in ws]


def add(factory, user_id, type_, ws=None, age=timedelta(0), payload=None, read=False):
    with factory() as db:
        n = Notification(
            user_id=user_id,
            workspace_id=ws,
            type=type_,
            payload=payload or {},
            created_at=_now() - age,
            read_at=_now() if read else None,
        )
        db.add(n)
        db.commit()
        return str(n.id)


def svc(factory):
    s = NotificationService()
    s._session_factory = factory
    return s


def as_user(user_id, ws_id):
    return verified_identity.set(
        {"user_id": str(user_id), "workspace_id": str(ws_id), "role": "owner"}
    )


async def list_(s, **kw):
    return await s.ListNotifications(
        notification_pb2.ListNotificationsRequest(**kw), MagicMock()
    )


@pytest.mark.asyncio
async def test_list_hides_other_workspace_rows(factory):
    u, o, (w1, w2, w3) = seed(factory)
    a = add(factory, u, "scan_completed", w1, timedelta(minutes=3))
    add(factory, u, "scan_completed", w2, timedelta(minutes=2))
    b = add(factory, u, "role_changed", w2, timedelta(minutes=1))
    tok = as_user(u, w1)
    try:
        res = await list_(svc(factory))
    finally:
        verified_identity.reset(tok)
    assert [n.id for n in res.notifications] == [b, a]  # newest first
    assert res.unread_count == 2


@pytest.mark.asyncio
async def test_list_keeps_removed_row_after_leaving(factory):
    u, o, (w1, w2, w3) = seed(factory)
    with factory() as db:
        db.query(WorkspaceMembership).filter_by(user_id=u, workspace_id=w2).delete()
        db.commit()
    add(factory, u, "scan_completed", w2, timedelta(minutes=3))
    removed = add(factory, u, "removed_from_workspace", w2, timedelta(minutes=2))
    add(factory, u, "role_changed", w2, timedelta(minutes=1))
    tok = as_user(u, w1)
    try:
        res = await list_(svc(factory))
        tok2 = as_user(u, w2)
        try:
            res2 = await list_(svc(factory))
        finally:
            verified_identity.reset(tok2)
    finally:
        verified_identity.reset(tok)
    assert [n.id for n in res.notifications] == [removed]
    assert [n.id for n in res2.notifications] == [removed]


@pytest.mark.asyncio
async def test_mark_read_ignores_foreign_ids(factory):
    u, o, (w1, w2, w3) = seed(factory)
    mine = add(factory, u, "scan_completed", w1)
    other = add(factory, o, "scan_completed", w1)
    tok = as_user(u, w1)
    try:
        res = await svc(factory).MarkNotificationsRead(
            notification_pb2.MarkNotificationsReadRequest(ids=[other, "bad", mine]),
            MagicMock(),
        )
        assert res.unread_count == 0
        add(factory, u, "scan_failed", w1)
        add(factory, u, "scan_failed", w2)
        res = await svc(factory).MarkNotificationsRead(
            notification_pb2.MarkNotificationsReadRequest(all=True), MagicMock()
        )
        assert res.unread_count == 0
    finally:
        verified_identity.reset(tok)
    with factory() as db:
        rows = {str(n.id): n for n in db.scalars(select(Notification))}
        assert rows[other].read_at is None
        assert rows[mine].read_at is not None
        # the hidden w2 row is not touched by all=true
        assert (
            sum(1 for n in rows.values() if n.user_id == u and n.read_at is None) == 1
        )


@pytest.mark.asyncio
async def test_purges_older_than_30_days(factory, monkeypatch):
    monkeypatch.setattr(notif_grpc, "_last_purge", 0.0)
    u, o, (w1, w2, w3) = seed(factory)
    add(factory, u, "scan_completed", w1, timedelta(days=31))
    keep = add(factory, u, "scan_completed", w1, timedelta(days=29))
    add(factory, o, "scan_completed", w1, timedelta(days=31))
    tok = as_user(u, w1)
    try:
        res = await list_(svc(factory))
    finally:
        verified_identity.reset(tok)
    assert [n.id for n in res.notifications] == [keep]
    with factory() as db:
        assert db.query(Notification).count() == 1
    # second poll within the interval neither purges nor shows expired rows
    late = add(factory, u, "scan_completed", w1, timedelta(days=40))
    tok = as_user(u, w1)
    try:
        res = await list_(svc(factory))
    finally:
        verified_identity.reset(tok)
    assert [n.id for n in res.notifications] == [keep]
    with factory() as db:
        assert db.get(Notification, uuid.UUID(late)) is not None


@pytest.mark.asyncio
async def test_before_cursor_tiebreaks_on_id(factory):
    u, o, (w1, _, _) = seed(factory)
    with factory() as db:
        ts = _now() - timedelta(minutes=1)
        for _ in range(3):
            db.add(
                Notification(
                    user_id=u,
                    workspace_id=w1,
                    type="scan_completed",
                    payload={},
                    created_at=ts,
                )
            )
        db.commit()
    tok = as_user(u, w1)
    try:
        seen = []
        page = await list_(svc(factory), limit=1)
        while page.notifications:
            n = page.notifications[0]
            seen.append(n.id)
            cursor = n.created_at.ToDatetime().isoformat() + "Z|" + n.id
            page = await list_(svc(factory), limit=1, before=cursor)
        bad = svc(factory)._list_sync(
            {"user_id": str(u), "workspace_id": str(w1)},
            notification_pb2.ListNotificationsRequest(before="2020-01-01T00:00:00Z|x"),
        )
    finally:
        verified_identity.reset(tok)
    assert len(seen) == 3 and len(set(seen)) == 3
    assert bad is None


@pytest.mark.asyncio
async def test_mark_read_caps_ids_at_200(factory):
    u, o, (w1, _, _) = seed(factory)
    ids = [add(factory, u, "scan_completed", w1) for _ in range(3)]
    tok = as_user(u, w1)
    try:
        monkey = notif_grpc.MAX_MARK_IDS
        notif_grpc.MAX_MARK_IDS = 2
        res = await svc(factory).MarkNotificationsRead(
            notification_pb2.MarkNotificationsReadRequest(ids=ids), MagicMock()
        )
    finally:
        notif_grpc.MAX_MARK_IDS = monkey
        verified_identity.reset(tok)
    assert res.unread_count == 1


@pytest.mark.asyncio
async def test_action_state_for_expired_invitation(factory):
    u, o, (w1, w2, w3) = seed(factory)
    ids = {}
    with factory() as db:
        for name, kw in {
            "pending": {"expires_at": _now() + timedelta(days=1)},
            "expired": {"expires_at": _now() - timedelta(days=1)},
            "accepted": {
                "expires_at": _now() + timedelta(days=1),
                "consumed_at": _now(),
            },
            "declined": {
                "expires_at": _now() + timedelta(days=1),
                "declined_at": _now(),
            },
        }.items():
            inv = WorkspaceInvitation(
                workspace_id=w3,
                email="u@x.io",
                role=UserRole.viewer,
                token_hash=name,
                invited_by=o,
                **kw,
            )
            db.add(inv)
            db.flush()
            ids[name] = str(inv.id)
        db.commit()
    nid = {
        name: add(
            factory,
            u,
            "invitation_received",
            w3,
            timedelta(seconds=i),
            {"invitation_id": inv_id},
        )
        for i, (name, inv_id) in enumerate(ids.items())
    }
    nid["gone"] = add(
        factory,
        u,
        "invitation_received",
        w3,
        payload={"invitation_id": str(uuid.uuid4())},
    )
    plain = add(factory, u, "scan_completed", w1)
    tok = as_user(u, w1)
    try:
        res = await list_(svc(factory))
    finally:
        verified_identity.reset(tok)
    states = {n.id: n.action_state for n in res.notifications}
    assert {k: states[v] for k, v in nid.items()} == {
        "pending": "pending",
        "expired": "expired",
        "accepted": "accepted",
        "declined": "declined",
        "gone": "expired",
    }
    assert states[plain] == ""


@pytest.mark.asyncio
async def test_list_limit_and_before_cursor(factory):
    u, o, (w1, _, _) = seed(factory)
    for i in range(3):
        add(factory, u, "scan_completed", w1, timedelta(minutes=i))
    tok = as_user(u, w1)
    try:
        page = await list_(svc(factory), limit=2)
        before = page.notifications[-1].created_at.ToDatetime().isoformat() + "Z"
        rest = await list_(svc(factory), limit=2, before=before)
    finally:
        verified_identity.reset(tok)
    assert len(page.notifications) == 2 and len(rest.notifications) == 1
    assert page.unread_count == 3


def test_notify_users_adds_rows_without_commit(factory):
    u, o, (w1, _, _) = seed(factory)
    with factory() as db:
        notify_users(db, [u, o], "scan_completed", {"a": 1}, w1)
        db.commit()
        assert db.query(Notification).count() == 2


def test_notify_workspace_members_runs_insert_select():
    cur = MagicMock()
    cur.rowcount = 2
    w, ex = uuid.uuid4(), uuid.uuid4()
    n = notify_workspace_members(cur, w, "agent_disconnected", {"x": 1}, {"owner"}, ex)
    assert n == 2
    sql, params = cur.execute.call_args.args
    assert "INSERT INTO notifications" in sql and "workspace_memberships" in sql
    assert json.dumps({"x": 1}) in params and ["owner"] in params


def test_notify_workspace_members_dedupe_by_scan_adds_not_exists():
    cur = MagicMock()
    cur.rowcount = 0
    w = uuid.uuid4()
    notify_workspace_members(
        cur, w, "report_ready", {"scan_id": "s1"}, dedupe_by_scan=True
    )
    sql, params = cur.execute.call_args.args
    assert "NOT EXISTS" in sql
    assert params.count("s1") == 2
    notify_workspace_members(cur, w, "report_ready", {"scan_id": "s1"})
    assert cur.execute.call_args.args[1].count("s1") == 0


def test_notify_agent_event_takes_advisory_lock_on_postgres():
    from types import SimpleNamespace

    from services.notifications import notify_agent_event

    db = MagicMock()
    db.get_bind.return_value.dialect.name = "postgresql"
    db.execute.return_value.scalars.return_value.all.return_value = [uuid.uuid4()]
    db.execute.return_value.all.return_value = []
    agent = SimpleNamespace(id=uuid.uuid4(), name="a", workspace_id=uuid.uuid4())
    notify_agent_event(db, agent, "agent_connected")
    sqls = [str(c.args[0]) for c in db.execute.call_args_list]
    assert any("pg_advisory_xact_lock" in q for q in sqls)
