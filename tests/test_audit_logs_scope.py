import uuid
from datetime import datetime, timedelta
from unittest.mock import MagicMock, patch

import grpc
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import aegis.v2.company_pb2 as company_pb2
from grpc_services.workspace import WorkspaceService
from models import Base
from models.audit_log import AuditLog

BASE = datetime(2026, 1, 1, 12, 0, 0)
WS_A = uuid.uuid4()
WS_B = uuid.uuid4()


@pytest.fixture
def service():
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    svc = WorkspaceService(email_service=MagicMock())
    svc._session_factory = sessionmaker(engine, expire_on_commit=False)
    with svc.session_factory() as db:
        for i, (ws, action) in enumerate(
            [(WS_A, "a1"), (WS_A, "a2"), (WS_B, "b1"), (None, "null1")]
        ):
            db.add(
                AuditLog(
                    id=uuid.uuid4(),
                    user_id=uuid.uuid4(),
                    workspace_id=ws,
                    action=action,
                    timestamp=BASE + timedelta(minutes=i),
                )
            )
        db.commit()
    yield svc
    engine.dispose()


async def _call(service, role, workspace_id=""):
    identity = {
        "user_id": str(uuid.uuid4()),
        "workspace_id": str(WS_A),
        "role": role,
    }
    ctx = MagicMock()
    with patch("grpc_services.utils.get_identity", return_value=identity):
        resp = await service.ListAuditLogs(
            company_pb2.ListAuditLogsRequest(workspace_id=workspace_id), ctx
        )
    code = ctx.set_code.call_args.args[0] if ctx.set_code.called else None
    return resp, code


def _actions(resp):
    return sorted(log.action for log in resp.logs)


@pytest.mark.asyncio
async def test_admin_empty_workspace_gets_active_workspace_only(service):
    resp, code = await _call(service, "admin")
    assert code is None
    assert _actions(resp) == ["a1", "a2"]
    assert resp.total == 2


@pytest.mark.asyncio
async def test_admin_other_workspace_denied(service):
    resp, code = await _call(service, "admin", str(WS_B))
    assert code == grpc.StatusCode.PERMISSION_DENIED
    assert list(resp.logs) == []


@pytest.mark.asyncio
async def test_admin_other_workspace_denied_even_if_member(service):
    from models.user import User, UserRole
    from models.workspace_membership import WorkspaceMembership

    with service.session_factory() as db:
        uid = uuid.uuid4()
        db.add(
            User(
                id=uid,
                name="A",
                email="a@b.com",
                password_hash="x",
                role=UserRole.admin,
            )
        )
        db.add(WorkspaceMembership(user_id=uid, workspace_id=WS_B, role=UserRole.admin))
        db.commit()
    resp, code = await _call(service, "admin", str(WS_B))
    assert code == grpc.StatusCode.PERMISSION_DENIED
    assert list(resp.logs) == []


@pytest.mark.asyncio
async def test_admin_own_workspace_ok(service):
    resp, code = await _call(service, "admin", str(WS_A))
    assert code is None
    assert _actions(resp) == ["a1", "a2"]


@pytest.mark.asyncio
async def test_admin_never_sees_null_workspace_rows(service):
    resp, _ = await _call(service, "admin")
    assert "null1" not in _actions(resp)
    resp, _ = await _call(service, "admin", str(WS_A))
    assert "null1" not in _actions(resp)


@pytest.mark.asyncio
async def test_superadmin_empty_sees_everything(service):
    resp, code = await _call(service, "superadmin")
    assert code is None
    assert _actions(resp) == ["a1", "a2", "b1", "null1"]


@pytest.mark.asyncio
async def test_superadmin_any_workspace(service):
    resp, code = await _call(service, "superadmin", str(WS_B))
    assert code is None
    assert _actions(resp) == ["b1"]


@pytest.mark.asyncio
@pytest.mark.parametrize("role", ["owner", "member", "viewer"])
async def test_non_admin_denied(service, role):
    resp, code = await _call(service, role)
    assert code == grpc.StatusCode.PERMISSION_DENIED
    assert list(resp.logs) == []


@pytest.mark.asyncio
async def test_admin_uppercase_own_workspace_accepted(service):
    resp, code = await _call(service, "admin", str(WS_A).upper())
    assert code is None
    assert _actions(resp) == ["a1", "a2"]


@pytest.mark.asyncio
async def test_admin_uppercase_other_workspace_denied(service):
    resp, code = await _call(service, "admin", str(WS_B).upper())
    assert code == grpc.StatusCode.PERMISSION_DENIED
    assert list(resp.logs) == []


@pytest.mark.asyncio
async def test_admin_malformed_workspace_denied(service):
    resp, code = await _call(service, "admin", "not-a-uuid")
    assert code == grpc.StatusCode.PERMISSION_DENIED
    assert list(resp.logs) == []


@pytest.mark.asyncio
async def test_superadmin_malformed_workspace_invalid_argument(service):
    resp, code = await _call(service, "superadmin", "not-a-uuid")
    assert code == grpc.StatusCode.INVALID_ARGUMENT
    assert list(resp.logs) == []


@pytest.mark.asyncio
async def test_unrelated_value_error_is_not_masked(service):
    with patch.object(service, "_list_audit_logs_db_sync", side_effect=ValueError("x")):
        with pytest.raises(ValueError):
            await _call(service, "superadmin", str(WS_B))


def _add_author_logs(service):
    from models.user import User, UserRole

    alice, bob, ghost = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    with service.session_factory() as db:
        db.add(
            User(
                id=alice,
                name="Alice",
                email="alice@x.com",
                password_hash="x",
                role=UserRole.admin,
            )
        )
        db.add(
            User(
                id=bob,
                name=None,
                email="bob@x.com",
                password_hash="x",
                role=UserRole.admin,
            )
        )
        for i, (uid, action) in enumerate(
            [
                (alice, "by_alice"),
                (alice, "by_alice2"),
                (bob, "by_bob"),
                (ghost, "by_ghost"),
                (None, "by_nobody"),
            ]
        ):
            db.add(
                AuditLog(
                    id=uuid.uuid4(),
                    user_id=uid,
                    workspace_id=WS_B,
                    action=action,
                    timestamp=BASE + timedelta(days=1, minutes=i),
                )
            )
        db.commit()


@pytest.mark.asyncio
async def test_entries_carry_author_name_and_email(service):
    _add_author_logs(service)
    resp, code = await _call(service, "superadmin", str(WS_B))
    assert code is None
    by_action = {log.action: log for log in resp.logs}
    assert by_action["by_alice"].user_name == "Alice"
    assert by_action["by_alice"].user_email == "alice@x.com"
    assert by_action["by_alice2"].user_email == "alice@x.com"
    assert by_action["by_bob"].user_name == ""
    assert by_action["by_bob"].user_email == "bob@x.com"


@pytest.mark.asyncio
async def test_deleted_or_missing_user_gives_empty_author(service):
    _add_author_logs(service)
    resp, _ = await _call(service, "superadmin", str(WS_B))
    by_action = {log.action: log for log in resp.logs}
    for action in ("by_ghost", "by_nobody"):
        assert by_action[action].user_name == ""
        assert by_action[action].user_email == ""
    assert by_action["by_nobody"].user_id == ""


@pytest.mark.asyncio
async def test_authors_fetched_in_one_query_for_the_page(service):
    from sqlalchemy import event

    _add_author_logs(service)
    user_selects = []
    engine = service.session_factory.kw["bind"]

    def on_exec(conn, cursor, statement, *a):
        if "FROM users" in statement:
            user_selects.append(statement)

    event.listen(engine, "before_cursor_execute", on_exec)
    try:
        resp, _ = await _call(service, "superadmin", str(WS_B))
    finally:
        event.remove(engine, "before_cursor_execute", on_exec)
    assert len(resp.logs) == 6
    assert len(user_selects) == 1


@pytest.mark.asyncio
async def test_admin_scoping_unchanged_with_authors(service):
    _add_author_logs(service)
    resp, code = await _call(service, "admin")
    assert code is None
    assert _actions(resp) == ["a1", "a2"]
    resp, code = await _call(service, "admin", str(WS_B))
    assert code == grpc.StatusCode.PERMISSION_DENIED
