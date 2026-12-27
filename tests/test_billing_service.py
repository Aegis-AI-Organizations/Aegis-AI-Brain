import pytest
from unittest.mock import MagicMock, patch
import grpc
import uuid

from grpc_services.billing import (
    BillingService,
    can_adjust_tokens,
    normalize_ledger_reason,
)
import aegis.v2.billing_pb2 as billing_pb2


@pytest.fixture
def billing_service():
    service = BillingService()
    service._session_factory = MagicMock()
    return service


@pytest.fixture
def mock_db(billing_service):
    db = MagicMock()
    billing_service._session_factory.return_value.__enter__.return_value = db
    billing_service._session_factory.return_value.__exit__.return_value = False
    return db


@pytest.mark.asyncio
async def test_get_balance_success(billing_service, mock_db):
    workspace_id = str(uuid.uuid4())
    mock_company = MagicMock()
    mock_company.id = workspace_id
    mock_company.token_balance = 500
    mock_db.query.return_value.filter.return_value.first.return_value = mock_company

    with patch("grpc_services.utils.get_identity") as mock_get_id:
        mock_get_id.return_value = {
            "user_id": "u1",
            "workspace_id": workspace_id,
            "role": "owner",
        }

        request = billing_pb2.GetBalanceRequest(workspace_id=workspace_id)
        context = MagicMock()

        response = await billing_service.GetBalance(request, context)
        assert response.balance == 500
        assert response.workspace_id == workspace_id


@pytest.mark.asyncio
async def test_get_balance_unauthorized_cross_tenant(billing_service, mock_db):
    my_company_id = str(uuid.uuid4())
    other_company_id = str(uuid.uuid4())

    with patch("grpc_services.utils.get_identity") as mock_get_id:
        mock_get_id.return_value = {
            "user_id": "u1",
            "workspace_id": my_company_id,
            "role": "owner",
        }

        request = billing_pb2.GetBalanceRequest(workspace_id=other_company_id)
        context = MagicMock()

        await billing_service.GetBalance(request, context)
        context.set_code.assert_called_with(grpc.StatusCode.PERMISSION_DENIED)


@pytest.mark.asyncio
@pytest.mark.parametrize("role", ["viewer", "operateur", "owner"])
@pytest.mark.parametrize(
    "method,request_type",
    [
        ("PreFlightCheck", billing_pb2.PreFlightCheckRequest),
        ("GetUsageStats", billing_pb2.GetUsageStatsRequest),
    ],
)
async def test_tenant_cannot_read_other_workspace_billing(
    billing_service, role, method, request_type
):
    with patch(
        "grpc_services.utils.get_identity",
        return_value={
            "user_id": "u1",
            "workspace_id": "workspace-a",
            "role": role,
        },
    ):
        context = MagicMock()
        await getattr(billing_service, method)(
            request_type(workspace_id="workspace-b"), context
        )
        context.set_code.assert_called_once_with(grpc.StatusCode.PERMISSION_DENIED)
        billing_service._session_factory.assert_not_called()


@pytest.mark.asyncio
async def test_get_ledger_success(billing_service, mock_db):
    workspace_id = str(uuid.uuid4())
    mock_entry = MagicMock()
    mock_entry.id = uuid.uuid4()
    mock_entry.workspace_id = workspace_id
    mock_entry.amount = -50
    mock_entry.reason = "Scan cost"
    mock_entry.scan_id = uuid.uuid4()
    from datetime import datetime

    mock_entry.created_at = datetime.now()

    mock_query = mock_db.query.return_value.filter.return_value
    mock_query.count.return_value = 1
    mock_query.order_by.return_value.limit.return_value.offset.return_value.all.return_value = [
        mock_entry
    ]

    with patch("grpc_services.utils.get_identity") as mock_get_id:
        mock_get_id.return_value = {
            "user_id": "u1",
            "workspace_id": workspace_id,
            "role": "owner",
        }

        request = billing_pb2.GetLedgerRequest(
            workspace_id=workspace_id, limit=10, offset=0
        )
        context = MagicMock()

        response = await billing_service.GetLedger(request, context)
        assert response.total == 1
        assert len(response.entries) == 1
        assert response.entries[0].amount == -50
        assert response.entries[0].reason == "Scan cost"


def test_can_adjust_tokens_allows_own_scan_consumption():
    identity = {"user_id": "u1", "workspace_id": "company-1", "role": "owner"}

    assert can_adjust_tokens(identity, "company-1", -35)


def test_can_adjust_tokens_rejects_cross_tenant_consumption():
    identity = {"user_id": "u1", "workspace_id": "company-1", "role": "owner"}

    assert not can_adjust_tokens(identity, "company-2", -35)


def test_can_adjust_tokens_rejects_client_credit_adjustment():
    identity = {"user_id": "u1", "workspace_id": "company-1", "role": "owner"}

    assert not can_adjust_tokens(identity, "company-1", 35)


def test_can_adjust_tokens_allows_billing_roles():
    identity = {"user_id": "u1", "workspace_id": "company-1", "role": "superadmin"}

    assert can_adjust_tokens(identity, "company-2", 35)


def test_normalize_ledger_reason_limits_database_length():
    reason = "x" * 300

    assert len(normalize_ledger_reason(reason)) == 255


def test_adjust_tokens_persists_scan_id_on_ledger_entry(billing_service, mock_db):
    workspace_id = str(uuid.uuid4())
    scan_id = str(uuid.uuid4())
    mock_company = MagicMock()
    mock_company.id = workspace_id
    mock_company.token_balance = 100
    mock_db.query.return_value.filter.return_value.with_for_update.return_value.first.return_value = mock_company

    balance, error = billing_service._adjust_tokens_db_sync(
        workspace_id, -5, "SCAN_START", scan_id
    )

    assert error is None
    assert balance == 95
    added_entry = mock_db.add.call_args.args[0]
    assert added_entry.scan_id == scan_id


def test_adjust_tokens_duplicate_scan_id_reason_is_idempotent(billing_service, mock_db):
    from sqlalchemy.exc import IntegrityError

    workspace_id = str(uuid.uuid4())
    scan_id = str(uuid.uuid4())
    mock_company = MagicMock()
    mock_company.id = workspace_id
    mock_company.token_balance = 100
    mock_fresh_company = MagicMock()
    mock_fresh_company.token_balance = 105

    mock_db.query.return_value.filter.return_value.with_for_update.return_value.first.return_value = mock_company
    mock_db.query.return_value.filter.return_value.first.return_value = (
        mock_fresh_company
    )
    mock_db.commit.side_effect = IntegrityError(
        "",
        {},
        Exception(
            "duplicate key value violates unique constraint "
            "ix_token_ledger_scan_id_reason_unique"
        ),
    )

    balance, error = billing_service._adjust_tokens_db_sync(
        workspace_id, 5, "SCAN_FAILURE_REFUND", scan_id
    )

    assert error is None
    assert balance == 105
    mock_db.rollback.assert_called_once()


def test_adjust_tokens_unrelated_integrity_error_is_not_swallowed(
    billing_service, mock_db
):
    from sqlalchemy.exc import IntegrityError

    workspace_id = str(uuid.uuid4())
    scan_id = str(uuid.uuid4())
    mock_company = MagicMock()
    mock_company.id = workspace_id
    mock_company.token_balance = 100
    mock_db.query.return_value.filter.return_value.with_for_update.return_value.first.return_value = mock_company
    mock_db.commit.side_effect = IntegrityError(
        "",
        {},
        Exception('null value in column "workspace_id" violates not-null constraint'),
    )

    balance, error = billing_service._adjust_tokens_db_sync(
        workspace_id, 5, "SCAN_FAILURE_REFUND", scan_id
    )

    assert balance is None
    assert error is not None


# --- low balance notifications (real sqlite session) ---


@pytest.fixture
def low_balance_env():
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from models import Base

    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(engine, expire_on_commit=False)
    service = BillingService()
    service._session_factory = factory
    yield service, factory
    engine.dispose()


def _seed_workspace(factory, balance):
    from models import User, UserRole, Workspace, WorkspaceMembership

    with factory() as db:
        owner = User(name="O", email="o@x.io", password_hash="h", role=UserRole.owner)
        viewer = User(name="V", email="v@x.io", password_hash="h", role=UserRole.viewer)
        db.add_all([owner, viewer])
        db.flush()
        ws = Workspace(
            name="w", owner_id=owner.id, visibility="shared", token_balance=balance
        )
        db.add(ws)
        db.flush()
        db.add(
            WorkspaceMembership(
                user_id=owner.id, workspace_id=ws.id, role=UserRole.owner
            )
        )
        db.add(
            WorkspaceMembership(
                user_id=viewer.id, workspace_id=ws.id, role=UserRole.viewer
            )
        )
        db.commit()
        return ws.id, owner.id, viewer.id


def _notifications(factory):
    from sqlalchemy import select

    from models import Notification

    with factory() as db:
        return db.execute(select(Notification)).scalars().all()


def test_low_balance_fires_once_on_crossing(low_balance_env):
    service, factory = low_balance_env
    ws_id, owner_id, _ = _seed_workspace(factory, 60)

    balance, error = service._adjust_tokens_db_sync(ws_id, -20, "SCAN_START")
    assert (balance, error) == (40, None)
    # Further debit while already below must not notify again.
    service._adjust_tokens_db_sync(ws_id, -5, "SCAN_START")

    rows = _notifications(factory)
    assert len(rows) == 1
    assert rows[0].type == "low_balance"
    assert rows[0].user_id == owner_id  # viewer is not notified
    assert rows[0].workspace_id == ws_id
    assert rows[0].payload == {"balance": 40}


def test_no_notification_when_already_below(low_balance_env):
    service, factory = low_balance_env
    ws_id, _, _ = _seed_workspace(factory, 30)

    service._adjust_tokens_db_sync(ws_id, -10, "SCAN_START")
    service._adjust_tokens_db_sync(ws_id, 100, "ADMIN_CREDIT")  # credit
    assert _notifications(factory) == []


def test_credit_never_notifies(low_balance_env):
    service, factory = low_balance_env
    ws_id, _, _ = _seed_workspace(factory, 100)

    service._adjust_tokens_db_sync(ws_id, 10, "ADMIN_CREDIT")
    assert _notifications(factory) == []


def test_notification_failure_does_not_break_debit(low_balance_env):
    service, factory = low_balance_env
    ws_id, _, _ = _seed_workspace(factory, 60)

    with patch("services.notifications.notify_users", side_effect=RuntimeError("x")):
        balance, error = service._adjust_tokens_db_sync(ws_id, -20, "SCAN_START")

    assert (balance, error) == (40, None)
    assert _notifications(factory) == []
    with factory() as db:
        from models import Workspace

        assert db.get(Workspace, ws_id).token_balance == 40
