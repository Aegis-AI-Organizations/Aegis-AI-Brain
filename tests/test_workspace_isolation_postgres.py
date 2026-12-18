"""Run with TEST_POSTGRES_URL against a disposable PostgreSQL database.

Proves that a single user with two workspaces never leaks agents, token
balance or ledger entries between them, using the real AuthService,
WorkspaceService, AgentService and BillingService wired to a real database
(the sqlite test engine can't model the native uuid columns these services
filter on with request-supplied string ids).
"""

import asyncio
import os
import uuid

import jwt
import pytest
import sqlalchemy as sa
from alembic import command
from alembic.config import Config
from sqlalchemy.orm import sessionmaker
from unittest.mock import MagicMock

import aegis.v2.auth_pb2 as auth_pb2
import aegis.v2.billing_pb2 as billing_pb2
import aegis.v2.company_pb2 as company_pb2
from config.config import JWT_SECRET
from grpc_services.agent import AgentService
from grpc_services.auth import AuthService
from grpc_services.billing import BillingService
from grpc_services.workspace import WorkspaceService
from grpc_services.utils import verified_identity
from models.agent import Agent


pytestmark = pytest.mark.skipif(
    not os.getenv("TEST_POSTGRES_URL"), reason="requires disposable PostgreSQL"
)


@pytest.fixture
def pg_session_factory():
    source_url = sa.make_url(os.environ["TEST_POSTGRES_URL"])
    database = f"workspace_isolation_{uuid.uuid4().hex}"
    url = source_url.set(database=database)
    admin = sa.create_engine(
        source_url.set(database="postgres"), isolation_level="AUTOCOMMIT"
    )
    with admin.connect() as connection:
        connection.exec_driver_sql(f'CREATE DATABASE "{database}"')

    engine = sa.create_engine(url)
    config = Config("alembic.ini")
    migration_env = {
        "POSTGRES_HOST": url.host,
        "POSTGRES_PORT": str(url.port),
        "POSTGRES_USER": url.username,
        "POSTGRES_PASSWORD": url.password,
        "POSTGRES_DB": url.database,
    }
    original = {key: os.environ.get(key) for key in migration_env}
    os.environ.update(migration_env)
    try:
        command.upgrade(config, "head")
        yield sessionmaker(engine, expire_on_commit=False)
    finally:
        engine.dispose()
        for key, value in original.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        with admin.connect() as connection:
            connection.exec_driver_sql(f'DROP DATABASE "{database}"')
        admin.dispose()


@pytest.fixture(autouse=True)
def _reset_verified_identity():
    yield
    verified_identity.set(None)


def _as(identity):
    verified_identity.set(identity)
    return MagicMock()


def _identity(user_id, workspace_id, role="owner"):
    return {"user_id": str(user_id), "workspace_id": str(workspace_id), "role": role}


async def _two_workspaces_for_one_user(pg_session_factory):
    auth = AuthService()
    auth._session_factory = pg_session_factory
    company_svc = WorkspaceService(email_service=MagicMock())
    company_svc._session_factory = pg_session_factory

    result, code = await asyncio.to_thread(
        auth._register_db_sync,
        auth_pb2.RegisterRequest(
            name="Ada", email="ada@example.com", password="strong-password-123"
        ),
    )
    assert code.name == "SUCCESS"
    access_token, _refresh_token = result
    claims = jwt.decode(access_token, JWT_SECRET, algorithms=["HS256"])
    user_id = claims["sub"]
    workspace_a = uuid.UUID(claims["workspace_id"])

    create_resp = await company_svc.CreateWorkspace(
        company_pb2.CreateWorkspaceRequest(name="Second", visibility="private"),
        _as(_identity(user_id, workspace_a)),
    )
    workspace_b = uuid.UUID(create_resp.workspace.id)
    return user_id, workspace_a, workspace_b


@pytest.mark.asyncio
async def test_agents_are_scoped_to_the_active_workspace(pg_session_factory):
    user_id, workspace_a, workspace_b = await _two_workspaces_for_one_user(
        pg_session_factory
    )

    with pg_session_factory() as db:
        db.add(
            Agent(
                id=str(uuid.uuid4()),
                workspace_id=workspace_a,
                name="agent-a",
                status="IDLE",
            )
        )
        db.add(
            Agent(
                id=str(uuid.uuid4()),
                workspace_id=workspace_b,
                name="agent-b",
                status="IDLE",
            )
        )
        db.commit()

    agents = AgentService(temporal_client=MagicMock())
    agents.session_factory = pg_session_factory

    resp_a = await agents.ListAgents(
        MagicMock(workspace_id=""), _as(_identity(user_id, workspace_a))
    )
    resp_b = await agents.ListAgents(
        MagicMock(workspace_id=""), _as(_identity(user_id, workspace_b))
    )

    assert [a.name for a in resp_a.agents] == ["agent-a"]
    assert [a.name for a in resp_b.agents] == ["agent-b"]


@pytest.mark.asyncio
async def test_token_balance_and_ledger_do_not_leak_across_workspaces(
    pg_session_factory,
):
    user_id, workspace_a, workspace_b = await _two_workspaces_for_one_user(
        pg_session_factory
    )

    billing = BillingService()
    billing._session_factory = pg_session_factory

    adjust_resp = await billing.AdjustTokens(
        billing_pb2.AdjustTokensRequest(
            workspace_id=str(workspace_a), amount=-20, reason="scan"
        ),
        _as(_identity(user_id, workspace_a)),
    )
    assert adjust_resp.balance == 80

    balance_b = await billing.GetBalance(
        billing_pb2.GetBalanceRequest(workspace_id=str(workspace_b)),
        _as(_identity(user_id, workspace_b)),
    )
    assert balance_b.balance == 0

    ledger_b = await billing.GetLedger(
        billing_pb2.GetLedgerRequest(workspace_id=str(workspace_b)),
        _as(_identity(user_id, workspace_b)),
    )
    assert ledger_b.total == 0

    denied_context = _as(_identity(user_id, workspace_b, role="viewer"))
    denied = await billing.GetBalance(
        billing_pb2.GetBalanceRequest(workspace_id=str(workspace_a)), denied_context
    )
    denied_context.set_code.assert_called_once()
    assert denied.balance == 0
