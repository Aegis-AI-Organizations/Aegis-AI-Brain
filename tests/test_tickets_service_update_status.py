import uuid
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import grpc
import pytest

import aegis.v2.ticket_pb2 as ticket_pb2
from grpc_services.tickets import TicketService
from models.support_ticket import SupportTicket, SupportTicketStatus


@pytest.fixture
def ticket_service():
    service = TicketService(email_service=MagicMock(), minio_client=MagicMock())
    service._session_factory = MagicMock()
    return service


@pytest.fixture
def mock_db(ticket_service):
    db = MagicMock()
    ticket_service._session_factory.return_value.__enter__.return_value = db
    ticket_service._session_factory.return_value.__exit__.return_value = False
    return db


def _context():
    return AsyncMock(spec=grpc.aio.ServicerContext)


def _make_ticket(workspace_id, status=SupportTicketStatus.open):
    now = datetime.now(timezone.utc)
    return SupportTicket(
        id=uuid.uuid4(),
        workspace_id=workspace_id,
        created_by=uuid.uuid4(),
        subject="Help",
        status=status,
        created_at=now,
        updated_at=now,
    )


@pytest.mark.asyncio
async def test_update_status_by_staff_succeeds(ticket_service, mock_db):
    ticket = _make_ticket(uuid.uuid4(), status=SupportTicketStatus.open)
    mock_db.query.return_value.filter.return_value.first.return_value = ticket

    with patch("grpc_services.utils.get_identity") as mock_get_id:
        mock_get_id.return_value = {
            "user_id": str(uuid.uuid4()),
            "workspace_id": "",
            "role": "support",
        }
        request = ticket_pb2.UpdateTicketStatusRequest(
            ticket_id=str(ticket.id), status=ticket_pb2.TICKET_STATUS_RESOLVED
        )
        context = _context()

        response = await ticket_service.UpdateTicketStatus(request, context)

    assert response.ticket.status == ticket_pb2.TICKET_STATUS_RESOLVED
    assert ticket.status == SupportTicketStatus.resolved
    mock_db.commit.assert_called_once()


@pytest.mark.asyncio
async def test_update_status_by_tenant_client_succeeds_on_own_ticket(
    ticket_service, mock_db
):
    # client can also change/reopen status per spec §6
    w1 = uuid.uuid4()
    ticket = _make_ticket(w1, status=SupportTicketStatus.resolved)
    mock_db.query.return_value.filter.return_value.first.return_value = ticket

    with patch("grpc_services.utils.get_identity") as mock_get_id:
        mock_get_id.return_value = {
            "user_id": str(uuid.uuid4()),
            "workspace_id": str(w1),
            "role": "owner",
        }
        request = ticket_pb2.UpdateTicketStatusRequest(
            ticket_id=str(ticket.id), status=ticket_pb2.TICKET_STATUS_OPEN
        )
        context = _context()

        response = await ticket_service.UpdateTicketStatus(request, context)

    assert response.ticket.status == ticket_pb2.TICKET_STATUS_OPEN
    assert ticket.status == SupportTicketStatus.open
    mock_db.commit.assert_called_once()


@pytest.mark.asyncio
async def test_update_status_cross_workspace_denied(ticket_service, mock_db):
    w1 = str(uuid.uuid4())
    w2 = uuid.uuid4()
    ticket = _make_ticket(w2)
    mock_db.query.return_value.filter.return_value.first.return_value = ticket

    with patch("grpc_services.utils.get_identity") as mock_get_id:
        mock_get_id.return_value = {
            "user_id": str(uuid.uuid4()),
            "workspace_id": w1,
            "role": "owner",
        }
        request = ticket_pb2.UpdateTicketStatusRequest(
            ticket_id=str(ticket.id), status=ticket_pb2.TICKET_STATUS_CLOSED
        )
        context = _context()
        context.abort.side_effect = grpc.aio.AbortError(
            grpc.StatusCode.PERMISSION_DENIED, "forbidden"
        )

        with pytest.raises(grpc.aio.AbortError):
            await ticket_service.UpdateTicketStatus(request, context)

    context.abort.assert_called_once()
    assert context.abort.call_args.args[0] == grpc.StatusCode.PERMISSION_DENIED
    mock_db.commit.assert_not_called()


@pytest.mark.asyncio
async def test_update_status_rejects_unspecified(ticket_service, mock_db):
    ticket = _make_ticket(uuid.uuid4())
    mock_db.query.return_value.filter.return_value.first.return_value = ticket

    with patch("grpc_services.utils.get_identity") as mock_get_id:
        mock_get_id.return_value = {
            "user_id": str(uuid.uuid4()),
            "workspace_id": "",
            "role": "support",
        }
        request = ticket_pb2.UpdateTicketStatusRequest(
            ticket_id=str(ticket.id), status=ticket_pb2.TICKET_STATUS_UNSPECIFIED
        )
        context = _context()
        context.abort.side_effect = grpc.aio.AbortError(
            grpc.StatusCode.INVALID_ARGUMENT, "unspecified status"
        )

        with pytest.raises(grpc.aio.AbortError):
            await ticket_service.UpdateTicketStatus(request, context)

    context.abort.assert_called_once()
    assert context.abort.call_args.args[0] == grpc.StatusCode.INVALID_ARGUMENT
    mock_db.commit.assert_not_called()
