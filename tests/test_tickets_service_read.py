import uuid
from datetime import datetime, timezone

import grpc
import pytest
from unittest.mock import AsyncMock, MagicMock, patch

import aegis.v2.ticket_pb2 as ticket_pb2
from grpc_services.tickets import TicketService
from models.support_ticket import (
    SupportTicket,
    SupportTicketAttachment,
    SupportTicketMessage,
    SupportTicketStatus,
)
from models.user import User


@pytest.fixture
def ticket_service():
    service = TicketService(email_service=MagicMock())
    service._session_factory = MagicMock()
    return service


@pytest.fixture
def mock_db(ticket_service):
    db = MagicMock()
    ticket_service._session_factory.return_value.__enter__.return_value = db
    ticket_service._session_factory.return_value.__exit__.return_value = False
    return db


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


def _context():
    context = AsyncMock(spec=grpc.aio.ServicerContext)
    return context


# --- ListTickets ---


@pytest.mark.asyncio
async def test_list_tickets_tenant_forces_own_workspace(ticket_service, mock_db):
    w1 = uuid.uuid4()
    w2 = uuid.uuid4()
    ticket_w1 = _make_ticket(w1)
    ticket_w2 = _make_ticket(w2)

    # If scoping is broken and no filter is applied, this unfiltered chain
    # would leak a ticket from another workspace.
    mock_db.query.return_value.order_by.return_value.all.return_value = [
        ticket_w1,
        ticket_w2,
    ]
    mock_db.query.return_value.filter.return_value.order_by.return_value.all.return_value = [
        ticket_w1
    ]

    with patch("grpc_services.utils.get_identity") as mock_get_id:
        mock_get_id.return_value = {
            "user_id": str(uuid.uuid4()),
            "workspace_id": str(w1),
            "role": "owner",
        }
        request = ticket_pb2.ListTicketsRequest(workspace_id="")
        context = _context()

        response = await ticket_service.ListTickets(request, context)

    assert [t.id for t in response.tickets] == [str(ticket_w1.id)]
    mock_db.query.return_value.filter.assert_called_once()


@pytest.mark.asyncio
async def test_list_tickets_tenant_cannot_request_other_workspace(
    ticket_service, mock_db
):
    w1 = str(uuid.uuid4())
    w2 = str(uuid.uuid4())

    with patch("grpc_services.utils.get_identity") as mock_get_id:
        mock_get_id.return_value = {
            "user_id": str(uuid.uuid4()),
            "workspace_id": w1,
            "role": "owner",
        }
        request = ticket_pb2.ListTicketsRequest(workspace_id=w2)
        context = _context()
        context.abort.side_effect = grpc.aio.AbortError(
            grpc.StatusCode.PERMISSION_DENIED, "forbidden"
        )

        with pytest.raises(grpc.aio.AbortError):
            await ticket_service.ListTickets(request, context)

    context.abort.assert_called_once()
    assert context.abort.call_args.args[0] == grpc.StatusCode.PERMISSION_DENIED


@pytest.mark.asyncio
async def test_list_tickets_internal_role_sees_all_when_no_filter(
    ticket_service, mock_db
):
    ticket_w1 = _make_ticket(uuid.uuid4())
    ticket_w2 = _make_ticket(uuid.uuid4())
    mock_db.query.return_value.order_by.return_value.all.return_value = [
        ticket_w1,
        ticket_w2,
    ]

    with patch("grpc_services.utils.get_identity") as mock_get_id:
        mock_get_id.return_value = {
            "user_id": str(uuid.uuid4()),
            "workspace_id": "",
            "role": "support",
        }
        request = ticket_pb2.ListTicketsRequest(workspace_id="")
        context = _context()

        response = await ticket_service.ListTickets(request, context)

    assert {t.id for t in response.tickets} == {str(ticket_w1.id), str(ticket_w2.id)}
    mock_db.query.return_value.filter.assert_not_called()


@pytest.mark.asyncio
async def test_list_tickets_applies_status_filter(ticket_service, mock_db):
    w1 = uuid.uuid4()
    ticket_open = _make_ticket(w1, status=SupportTicketStatus.open)
    ticket_closed = _make_ticket(w1, status=SupportTicketStatus.closed)

    # If the status filter were ignored, this unfiltered chain would leak
    # the closed ticket alongside the open one.
    mock_db.query.return_value.filter.return_value.order_by.return_value.all.return_value = [
        ticket_open,
        ticket_closed,
    ]
    mock_db.query.return_value.filter.return_value.filter.return_value.order_by.return_value.all.return_value = [
        ticket_open
    ]

    with patch("grpc_services.utils.get_identity") as mock_get_id:
        mock_get_id.return_value = {
            "user_id": str(uuid.uuid4()),
            "workspace_id": str(w1),
            "role": "owner",
        }
        request = ticket_pb2.ListTicketsRequest(
            workspace_id="", status_filter=ticket_pb2.TICKET_STATUS_OPEN
        )
        context = _context()

        response = await ticket_service.ListTickets(request, context)

    assert [t.id for t in response.tickets] == [str(ticket_open.id)]
    mock_db.query.return_value.filter.return_value.filter.assert_called_once()


# --- GetTicket ---


@pytest.mark.asyncio
async def test_get_ticket_tenant_other_workspace_denied(ticket_service, mock_db):
    w1 = str(uuid.uuid4())
    w2 = uuid.uuid4()
    ticket = _make_ticket(w2)

    mock_db.query.return_value.filter.return_value.first.return_value = ticket

    with patch("grpc_services.utils.get_identity") as mock_get_id:
        mock_get_id.return_value = {
            "user_id": str(uuid.uuid4()),
            "workspace_id": w1,
            "role": "viewer",
        }
        request = ticket_pb2.GetTicketRequest(ticket_id=str(ticket.id))
        context = _context()
        context.abort.side_effect = grpc.aio.AbortError(
            grpc.StatusCode.PERMISSION_DENIED, "forbidden"
        )

        with pytest.raises(grpc.aio.AbortError):
            await ticket_service.GetTicket(request, context)

    context.abort.assert_called_once()
    assert context.abort.call_args.args[0] == grpc.StatusCode.PERMISSION_DENIED


@pytest.mark.asyncio
async def test_get_ticket_internal_role_allowed_any_workspace(ticket_service, mock_db):
    ticket = _make_ticket(uuid.uuid4())
    now = datetime.now(timezone.utc)
    author = User(id=uuid.uuid4(), email="client@example.com")
    message = SupportTicketMessage(
        id=uuid.uuid4(),
        ticket_id=ticket.id,
        author_id=author.id,
        body="Hello",
        created_at=now,
    )
    attachment = SupportTicketAttachment(
        id=uuid.uuid4(),
        message_id=message.id,
        object_name="tickets/photo.jpg",
        content_type="image/jpeg",
        size_bytes=1234,
        created_at=now,
    )

    query_results = {
        SupportTicket: MagicMock(),
        SupportTicketMessage: MagicMock(),
        SupportTicketAttachment: MagicMock(),
        User: MagicMock(),
    }
    query_results[SupportTicket].filter.return_value.first.return_value = ticket
    query_results[
        SupportTicketMessage
    ].filter.return_value.order_by.return_value.all.return_value = [message]
    query_results[SupportTicketAttachment].filter.return_value.all.return_value = [
        attachment
    ]
    query_results[User].filter.return_value.all.return_value = [author]
    mock_db.query.side_effect = lambda model: query_results[model]

    with patch("grpc_services.utils.get_identity") as mock_get_id:
        mock_get_id.return_value = {
            "user_id": str(uuid.uuid4()),
            "workspace_id": str(uuid.uuid4()),
            "role": "support",
        }
        request = ticket_pb2.GetTicketRequest(ticket_id=str(ticket.id))
        context = _context()

        response = await ticket_service.GetTicket(request, context)

    assert response.ticket.id == str(ticket.id)
    assert len(response.messages) == 1
    assert response.messages[0].author_email == "client@example.com"
    assert len(response.messages[0].attachments) == 1
    assert response.messages[0].attachments[0].object_name == "tickets/photo.jpg"
