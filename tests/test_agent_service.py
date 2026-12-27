import pytest
from unittest.mock import MagicMock, patch, AsyncMock
import uuid
from types import SimpleNamespace
import grpc
from datetime import datetime, timedelta, timezone
from grpc_services.agent import AgentService
from grpc_services.utils import verified_identity
import aegis.v2.agent_pb2 as agent_pb2

VALID_AGENT_TOKEN = "ag_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefg"


@pytest.fixture
def agent_service():
    with (
        patch("grpc_services.agent.get_session_factory"),
        patch("grpc_services.agent.Minio"),
    ):
        service = AgentService()
        return service


@pytest.mark.asyncio
async def test_register_agent_success(agent_service):
    token = VALID_AGENT_TOKEN
    workspace_id = "comp_123"
    request = agent_pb2.RegisterAgentRequest(token=token, name="TestAgent")
    context = AsyncMock(spec=grpc.aio.ServicerContext)

    # Mock the internal auth verification
    with (
        patch(
            "grpc_services.internal_auth.InternalAuthService._verify_token_db_sync",
            return_value=workspace_id,
        ),
        patch("asyncio.to_thread", side_effect=[workspace_id, None]),
    ):
        response = await agent_service.RegisterAgent(request, context)
        assert response.agent_id is not None


@pytest.mark.asyncio
async def test_register_agent_reuses_existing_agent(agent_service):
    token = VALID_AGENT_TOKEN
    workspace_id = "comp_123"
    request = agent_pb2.RegisterAgentRequest(token=token, name="TestAgent")
    context = AsyncMock(spec=grpc.aio.ServicerContext)

    existing_agent = MagicMock()
    existing_agent.id = uuid.uuid4()
    existing_agent.workspace_id = workspace_id
    existing_agent.name = "TestAgent"
    existing_agent.status = "OLD"
    existing_agent.last_seen = None
    existing_agent.token_hash = None

    query = MagicMock()
    query.filter.return_value.first.return_value = existing_agent
    fake_db = MagicMock()
    fake_db.query.return_value = query
    fake_session = MagicMock()
    fake_session.__enter__.return_value = fake_db
    fake_session.__exit__.return_value = False

    agent_service.session_factory = MagicMock(return_value=fake_session)

    async def passthrough_to_thread(func, *args, **kwargs):
        return func(*args, **kwargs)

    with (
        patch(
            "grpc_services.internal_auth.InternalAuthService._verify_token_db_sync",
            return_value=workspace_id,
        ),
        patch("asyncio.to_thread", new=passthrough_to_thread),
    ):
        response = await agent_service.RegisterAgent(request, context)

    assert response.agent_id == str(existing_agent.id)
    assert response.agent_secret
    assert existing_agent.status == "IDLE"
    assert existing_agent.token_hash is not None


@pytest.mark.asyncio
async def test_register_agent_invalid_token(agent_service):
    request = agent_pb2.RegisterAgentRequest(token="invalid", name="TestAgent")
    context = AsyncMock(spec=grpc.aio.ServicerContext)
    # Define a side effect that behaves like abort
    context.abort.side_effect = grpc.aio.AbortError(
        grpc.StatusCode.UNAUTHENTICATED, "Invalid token"
    )

    with (
        patch(
            "grpc_services.internal_auth.InternalAuthService._verify_token_db_sync",
            return_value=None,
        ),
        patch("asyncio.to_thread", return_value=None),
    ):
        with pytest.raises(grpc.aio.AbortError):
            await agent_service.RegisterAgent(request, context)


@pytest.mark.asyncio
async def test_update_agent_status_success(agent_service):
    agent_id = str(uuid.uuid4())
    request = agent_pb2.UpdateAgentStatusRequest(agent_id=agent_id, status="IDLE")
    context = AsyncMock(spec=grpc.aio.ServicerContext)

    with patch("asyncio.to_thread", return_value=True):
        response = await agent_service.UpdateAgentStatus(request, context)
        assert response.success is True


@pytest.mark.asyncio
async def test_get_upload_link_success(agent_service):
    agent_id = str(uuid.uuid4())
    request = agent_pb2.GetUploadLinkRequest(agent_id=agent_id, filename="logs.tar.gz")
    context = AsyncMock(spec=grpc.aio.ServicerContext)

    with patch("asyncio.to_thread", side_effect=[True, None, "http://minio/upload"]):
        # We mock asyncio.to_thread directly to avoid issues with mocked MinIO methods
        response = await agent_service.GetUploadLink(request, context)
        assert response.url == "http://minio/upload"
        assert response.method == "PUT"
        assert response.object_name.endswith("_logs.tar.gz")


@pytest.mark.asyncio
async def test_get_upload_link_agent_not_found(agent_service):
    request = agent_pb2.GetUploadLinkRequest(agent_id="unknown", filename="test.txt")
    context = AsyncMock(spec=grpc.aio.ServicerContext)
    context.abort.side_effect = grpc.aio.AbortError(
        grpc.StatusCode.NOT_FOUND, "Agent not found"
    )

    with patch("asyncio.to_thread", return_value=None):
        with pytest.raises(grpc.aio.AbortError):
            await agent_service.GetUploadLink(request, context)


@pytest.mark.asyncio
async def test_register_agent_db_error(agent_service):
    request = agent_pb2.RegisterAgentRequest(token=VALID_AGENT_TOKEN, name="TestAgent")
    context = AsyncMock(spec=grpc.aio.ServicerContext)
    context.abort.side_effect = grpc.aio.AbortError(
        grpc.StatusCode.INTERNAL, "DB error"
    )

    with (
        patch(
            "grpc_services.internal_auth.InternalAuthService._verify_token_db_sync",
            return_value="comp_1",
        ),
        patch("asyncio.to_thread", side_effect=["comp_1", Exception("db error")]),
    ):
        with pytest.raises(grpc.aio.AbortError):
            await agent_service.RegisterAgent(request, context)


@pytest.mark.asyncio
async def test_update_agent_status_not_found(agent_service):
    request = agent_pb2.UpdateAgentStatusRequest(agent_id="unknown", status="IDLE")
    context = AsyncMock(spec=grpc.aio.ServicerContext)
    context.abort.side_effect = grpc.aio.AbortError(
        grpc.StatusCode.NOT_FOUND, "Not found"
    )

    with patch("asyncio.to_thread", return_value=False):
        with pytest.raises(grpc.aio.AbortError):
            await agent_service.UpdateAgentStatus(request, context)


@pytest.mark.asyncio
async def test_update_agent_status_error(agent_service):
    request = agent_pb2.UpdateAgentStatusRequest(agent_id="a1", status="IDLE")
    context = AsyncMock(spec=grpc.aio.ServicerContext)
    context.abort.side_effect = grpc.aio.AbortError(grpc.StatusCode.INTERNAL, "Error")

    with patch("asyncio.to_thread", side_effect=Exception("error")):
        with pytest.raises(grpc.aio.AbortError):
            await agent_service.UpdateAgentStatus(request, context)


@pytest.mark.asyncio
async def test_get_upload_link_error(agent_service):
    request = agent_pb2.GetUploadLinkRequest(agent_id="a1", filename="test.txt")
    context = AsyncMock(spec=grpc.aio.ServicerContext)
    context.abort.side_effect = grpc.aio.AbortError(grpc.StatusCode.INTERNAL, "Error")

    with patch("asyncio.to_thread", side_effect=[True, None, Exception("minio error")]):
        with pytest.raises(grpc.aio.AbortError):
            await agent_service.GetUploadLink(request, context)


@pytest.mark.asyncio
async def test_verify_agent_secret_success(agent_service):
    request = agent_pb2.VerifyAgentSecretRequest(agent_id="a1", secret="s1")
    context = AsyncMock(spec=grpc.aio.ServicerContext)

    with patch("asyncio.to_thread", return_value=(True, "comp1")):
        response = await agent_service.VerifyAgentSecret(request, context)
        assert response.valid is True
        assert response.tenant_id == "comp1"


@pytest.mark.asyncio
async def test_verify_agent_secret_failure(agent_service):
    request = agent_pb2.VerifyAgentSecretRequest(agent_id="a1", secret="wrong")
    context = AsyncMock(spec=grpc.aio.ServicerContext)

    with patch("asyncio.to_thread", return_value=(False, "")):
        response = await agent_service.VerifyAgentSecret(request, context)
        assert response.valid is False


@pytest.mark.asyncio
async def test_verify_agent_secret_exception(agent_service):
    request = agent_pb2.VerifyAgentSecretRequest(agent_id="a1", secret="s1")
    context = AsyncMock(spec=grpc.aio.ServicerContext)

    with patch("asyncio.to_thread", side_effect=Exception("error")):
        response = await agent_service.VerifyAgentSecret(request, context)
        assert response.valid is False


@pytest.mark.asyncio
async def test_list_agents_for_current_company(agent_service):
    now = datetime.now(timezone.utc)
    agent = MagicMock()
    agent.id = uuid.uuid4()
    agent.workspace_id = uuid.uuid4()
    agent.name = "prod-agent"
    agent.status = "IDLE"
    agent.last_seen = now
    agent.created_at = now - timedelta(minutes=1)
    request = agent_pb2.ListAgentsRequest()
    context = AsyncMock(spec=grpc.aio.ServicerContext)
    identity_token = verified_identity.set(
        {"user_id": "user-1", "workspace_id": str(agent.workspace_id), "role": "owner"}
    )

    try:
        with patch("asyncio.to_thread", return_value=[agent]):
            response = await agent_service.ListAgents(request, context)
    finally:
        verified_identity.reset(identity_token)

    assert len(response.agents) == 1
    assert response.agents[0].id == str(agent.id)
    assert response.agents[0].workspace_id == str(agent.workspace_id)
    assert response.agents[0].name == "prod-agent"
    assert response.agents[0].status == "IDLE"


@pytest.mark.asyncio
async def test_list_agents_blocks_cross_company_access(agent_service):
    request = agent_pb2.ListAgentsRequest(workspace_id="other-company")
    context = AsyncMock(spec=grpc.aio.ServicerContext)
    context.abort.side_effect = grpc.aio.AbortError(
        grpc.StatusCode.PERMISSION_DENIED, "forbidden"
    )
    identity_token = verified_identity.set(
        {"user_id": "user-1", "workspace_id": "company-1", "role": "owner"}
    )

    try:
        with pytest.raises(grpc.aio.AbortError):
            await agent_service.ListAgents(request, context)
    finally:
        verified_identity.reset(identity_token)


@pytest.mark.asyncio
async def test_agent_status_summary_counts_active_and_inactive(agent_service):
    now = datetime.now(timezone.utc)
    active_agent = MagicMock()
    active_agent.last_seen = now
    active_agent.status = "IDLE"
    inactive_agent = MagicMock()
    inactive_agent.last_seen = now - timedelta(minutes=10)
    inactive_agent.status = "IDLE"
    offline_agent = MagicMock()
    offline_agent.last_seen = now
    offline_agent.status = "OFFLINE"
    request = agent_pb2.GetAgentStatusSummaryRequest()
    context = AsyncMock(spec=grpc.aio.ServicerContext)
    identity_token = verified_identity.set(
        {"user_id": "user-1", "workspace_id": "company-1", "role": "viewer"}
    )

    try:
        with patch(
            "asyncio.to_thread",
            return_value=[active_agent, inactive_agent, offline_agent],
        ):
            response = await agent_service.GetAgentStatusSummary(request, context)
    finally:
        verified_identity.reset(identity_token)

    assert response.total_agents == 3
    assert response.active_agents == 1
    assert response.inactive_agents == 2
    assert response.HasField("last_seen")


# --- agent connected / disconnected notifications ---------------------------
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from models import (
    Agent,
    Base,
    Notification,
    User,
    UserRole,
    Workspace,
    WorkspaceMembership,
)
from services.agent_watcher import AgentWatcher


@pytest.fixture
def notif_factory():
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    yield sessionmaker(engine, expire_on_commit=False)
    engine.dispose()


def _seed_agent_ws(factory, status="IDLE", with_agent=True):
    with factory() as db:
        owner = User(name="O", email="o@x.io", password_hash="h", role=UserRole.owner)
        viewer = User(name="V", email="v@x.io", password_hash="h", role=UserRole.viewer)
        db.add_all([owner, viewer])
        db.flush()
        ws = Workspace(
            name="w", owner_id=owner.id, visibility="shared", token_balance=0
        )
        db.add(ws)
        db.flush()
        db.add_all(
            [
                WorkspaceMembership(
                    user_id=owner.id, workspace_id=ws.id, role=UserRole.owner
                ),
                WorkspaceMembership(
                    user_id=viewer.id, workspace_id=ws.id, role=UserRole.viewer
                ),
            ]
        )
        agent = None
        if with_agent:
            agent = Agent(workspace_id=ws.id, name="srv-1", status=status)
            db.add(agent)
        db.commit()
        return owner.id, viewer.id, ws.id, (agent.id if agent else None)


def _watcher(factory):
    with patch("services.agent_watcher.get_engine"):
        w = AgentWatcher()
    w.engine = factory.kw["bind"]
    return w


def _notifs(factory, type_=None):
    with factory() as db:
        q = select(Notification)
        if type_:
            q = q.where(Notification.type == type_)
        return list(db.scalars(q))


@pytest.mark.asyncio
async def test_agent_offline_notifies_owner(notif_factory):
    owner_id, _, ws_id, agent_id = _seed_agent_ws(notif_factory)
    await _watcher(notif_factory)._handle_agent_offline(agent_id)
    rows = _notifs(notif_factory, "agent_disconnected")
    assert [r.user_id for r in rows] == [owner_id]
    assert rows[0].workspace_id == ws_id
    assert rows[0].payload == {"agent_id": str(agent_id), "agent_name": "srv-1"}


@pytest.mark.asyncio
async def test_agent_flapping_is_debounced(notif_factory):
    _, _, _, agent_id = _seed_agent_ws(notif_factory)
    w = _watcher(notif_factory)
    await w._handle_agent_offline(agent_id)
    await w._handle_agent_offline(agent_id)
    assert len(_notifs(notif_factory, "agent_disconnected")) == 1


@pytest.mark.asyncio
async def test_viewer_not_notified(notif_factory):
    _, viewer_id, _, agent_id = _seed_agent_ws(notif_factory)
    await _watcher(notif_factory)._handle_agent_offline(agent_id)
    assert viewer_id not in [r.user_id for r in _notifs(notif_factory)]


@pytest.mark.asyncio
async def test_agent_status_offline_to_idle_notifies_connected(
    agent_service, notif_factory
):
    owner_id, _, _, agent_id = _seed_agent_ws(notif_factory, status="OFFLINE")
    agent_service.session_factory = notif_factory
    context = AsyncMock(spec=grpc.aio.ServicerContext)
    req = SimpleNamespace(agent_id=agent_id, status="IDLE")
    await agent_service.UpdateAgentStatus(req, context)
    rows = _notifs(notif_factory, "agent_connected")
    assert [r.user_id for r in rows] == [owner_id]
    # heartbeat from an already-online agent does not notify again
    await agent_service.UpdateAgentStatus(req, context)
    assert len(_notifs(notif_factory, "agent_connected")) == 1


@pytest.mark.asyncio
async def test_online_agent_heartbeat_does_not_notify(agent_service, notif_factory):
    _, _, _, agent_id = _seed_agent_ws(notif_factory, status="IDLE")
    agent_service.session_factory = notif_factory
    req = SimpleNamespace(agent_id=agent_id, status="IDLE")
    await agent_service.UpdateAgentStatus(req, AsyncMock(spec=grpc.aio.ServicerContext))
    assert _notifs(notif_factory) == []


@pytest.mark.asyncio
async def test_register_new_agent_notifies_connected(agent_service, notif_factory):
    owner_id, _, ws_id, _ = _seed_agent_ws(notif_factory, with_agent=False)
    agent_service.session_factory = notif_factory
    req = agent_pb2.RegisterAgentRequest(token=VALID_AGENT_TOKEN, name="new-agent")
    with patch(
        "grpc_services.internal_auth.InternalAuthService._verify_token_db_sync",
        return_value=ws_id,
    ):
        await agent_service.RegisterAgent(req, AsyncMock(spec=grpc.aio.ServicerContext))
    rows = _notifs(notif_factory, "agent_connected")
    assert [r.user_id for r in rows] == [owner_id]
    assert rows[0].payload["agent_name"] == "new-agent"
