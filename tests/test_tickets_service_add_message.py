import uuid
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import grpc
import pytest

import aegis.v2.ticket_pb2 as ticket_pb2
from grpc_services.tickets import TicketService
from models.support_ticket import SupportTicket, SupportTicketStatus
from models.user import User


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


def _staff_user(email="support@aegis.ai"):
    return User(id=uuid.uuid4(), email=email)


def _wire_query(mock_db, query_results):
    mock_db.query.side_effect = lambda model: query_results[model]


@pytest.mark.asyncio
async def test_add_message_reopens_resolved_ticket(ticket_service, mock_db):
    w1 = uuid.uuid4()
    ticket = _make_ticket(w1, status=SupportTicketStatus.resolved)

    query_results = {SupportTicket: MagicMock(), User: MagicMock()}
    query_results[SupportTicket].filter.return_value.first.return_value = ticket
    query_results[User].filter.return_value.all.return_value = []
    _wire_query(mock_db, query_results)

    with patch("grpc_services.utils.get_identity") as mock_get_id, patch(
        "grpc_services.tickets.notify_users"
    ), patch("grpc_services.tickets.send_ticket_notification_email"):
        mock_get_id.return_value = {
            "user_id": str(uuid.uuid4()),
            "workspace_id": str(w1),
            "role": "owner",
        }
        request = ticket_pb2.AddTicketMessageRequest(
            ticket_id=str(ticket.id), body="Still broken", attachments=[]
        )
        context = _context()

        response = await ticket_service.AddTicketMessage(request, context)

    assert response.ticket.status == ticket_pb2.TICKET_STATUS_OPEN
    assert ticket.status == SupportTicketStatus.open


@pytest.mark.asyncio
async def test_add_message_staff_reply_does_not_reopen_by_itself(
    ticket_service, mock_db
):
    w1 = uuid.uuid4()
    ticket = _make_ticket(w1, status=SupportTicketStatus.resolved)
    previous_updated_at = ticket.updated_at

    query_results = {SupportTicket: MagicMock(), User: MagicMock()}
    query_results[SupportTicket].filter.return_value.first.return_value = ticket
    query_results[User].join.return_value.filter.return_value.all.return_value = []
    _wire_query(mock_db, query_results)

    with patch("grpc_services.utils.get_identity") as mock_get_id, patch(
        "grpc_services.tickets.notify_users"
    ), patch("grpc_services.tickets.send_ticket_notification_email"):
        mock_get_id.return_value = {
            "user_id": str(uuid.uuid4()),
            "workspace_id": "",
            "role": "support",
        }
        request = ticket_pb2.AddTicketMessageRequest(
            ticket_id=str(ticket.id), body="On it", attachments=[]
        )
        context = _context()

        response = await ticket_service.AddTicketMessage(request, context)

    assert response.ticket.status == ticket_pb2.TICKET_STATUS_RESOLVED
    assert ticket.status == SupportTicketStatus.resolved
    # Status-changing behavior doesn't apply here, but updated_at must still
    # move forward so ListTickets' updated_at-desc ordering reflects activity.
    assert ticket.updated_at > previous_updated_at


@pytest.mark.asyncio
async def test_add_message_bumps_updated_at_even_without_status_change(
    ticket_service, mock_db
):
    w1 = uuid.uuid4()
    ticket = _make_ticket(w1, status=SupportTicketStatus.open)
    previous_updated_at = ticket.updated_at

    query_results = {SupportTicket: MagicMock(), User: MagicMock()}
    query_results[SupportTicket].filter.return_value.first.return_value = ticket
    query_results[User].filter.return_value.all.return_value = []
    _wire_query(mock_db, query_results)

    with patch("grpc_services.utils.get_identity") as mock_get_id, patch(
        "grpc_services.tickets.notify_users"
    ), patch("grpc_services.tickets.send_ticket_notification_email"):
        mock_get_id.return_value = {
            "user_id": str(uuid.uuid4()),
            "workspace_id": str(w1),
            "role": "owner",
        }
        request = ticket_pb2.AddTicketMessageRequest(
            ticket_id=str(ticket.id), body="Any news?", attachments=[]
        )
        context = _context()

        response = await ticket_service.AddTicketMessage(request, context)

    assert response.ticket.status == ticket_pb2.TICKET_STATUS_OPEN
    assert ticket.status == SupportTicketStatus.open
    assert ticket.updated_at > previous_updated_at


@pytest.mark.asyncio
async def test_add_message_rejects_disallowed_content_type(ticket_service, mock_db):
    w1 = uuid.uuid4()
    ticket = _make_ticket(w1)

    mock_db.query.return_value.filter.return_value.first.return_value = ticket

    with patch("grpc_services.utils.get_identity") as mock_get_id:
        mock_get_id.return_value = {
            "user_id": str(uuid.uuid4()),
            "workspace_id": str(w1),
            "role": "owner",
        }
        request = ticket_pb2.AddTicketMessageRequest(
            ticket_id=str(ticket.id),
            body="It's broken",
            attachments=[
                ticket_pb2.AttachmentInput(
                    object_name="tickets/doc.txt",
                    content_type="text/plain",
                    size_bytes=10,
                )
            ],
        )
        context = _context()
        context.abort.side_effect = grpc.aio.AbortError(
            grpc.StatusCode.INVALID_ARGUMENT, "unsupported content type"
        )

        with pytest.raises(grpc.aio.AbortError):
            await ticket_service.AddTicketMessage(request, context)

    context.abort.assert_called_once()
    assert context.abort.call_args.args[0] == grpc.StatusCode.INVALID_ARGUMENT
    ticket_service.minio_client.object_exists.assert_not_called()
    mock_db.add.assert_not_called()


@pytest.mark.asyncio
async def test_add_message_cross_workspace_denied(ticket_service, mock_db):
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
        request = ticket_pb2.AddTicketMessageRequest(
            ticket_id=str(ticket.id), body="Hello", attachments=[]
        )
        context = _context()
        context.abort.side_effect = grpc.aio.AbortError(
            grpc.StatusCode.PERMISSION_DENIED, "forbidden"
        )

        with pytest.raises(grpc.aio.AbortError):
            await ticket_service.AddTicketMessage(request, context)

    context.abort.assert_called_once()
    assert context.abort.call_args.args[0] == grpc.StatusCode.PERMISSION_DENIED
    mock_db.add.assert_not_called()


@pytest.mark.asyncio
async def test_add_message_rejects_missing_minio_object(ticket_service, mock_db):
    w1 = uuid.uuid4()
    ticket = _make_ticket(w1)
    ticket_service.minio_client.object_exists.return_value = False

    mock_db.query.return_value.filter.return_value.first.return_value = ticket

    with patch("grpc_services.utils.get_identity") as mock_get_id:
        mock_get_id.return_value = {
            "user_id": str(uuid.uuid4()),
            "workspace_id": str(w1),
            "role": "owner",
        }
        request = ticket_pb2.AddTicketMessageRequest(
            ticket_id=str(ticket.id),
            body="It's broken",
            attachments=[
                ticket_pb2.AttachmentInput(
                    object_name="tickets/missing.png",
                    content_type="image/png",
                    size_bytes=10,
                )
            ],
        )
        context = _context()
        context.abort.side_effect = grpc.aio.AbortError(
            grpc.StatusCode.INVALID_ARGUMENT, "missing attachment"
        )

        with pytest.raises(grpc.aio.AbortError):
            await ticket_service.AddTicketMessage(request, context)

    context.abort.assert_called_once()
    assert context.abort.call_args.args[0] == grpc.StatusCode.INVALID_ARGUMENT
    ticket_service.minio_client.object_exists.assert_called_once_with(
        "tickets/missing.png"
    )
    mock_db.add.assert_not_called()


@pytest.mark.asyncio
async def test_add_message_notifies_the_other_party(ticket_service, mock_db):
    # --- client message -> notifies all internal-role users ---
    w1 = uuid.uuid4()
    ticket = _make_ticket(w1)
    staff1 = _staff_user("support@aegis.ai")
    staff2 = _staff_user("technicien@aegis.ai")

    query_results = {SupportTicket: MagicMock(), User: MagicMock()}
    query_results[SupportTicket].filter.return_value.first.return_value = ticket
    query_results[User].filter.return_value.all.return_value = [staff1, staff2]
    _wire_query(mock_db, query_results)

    with patch("grpc_services.utils.get_identity") as mock_get_id, patch(
        "grpc_services.tickets.notify_users"
    ) as mock_notify, patch(
        "grpc_services.tickets.send_ticket_notification_email"
    ) as mock_email:
        mock_get_id.return_value = {
            "user_id": str(uuid.uuid4()),
            "workspace_id": str(w1),
            "role": "owner",
        }
        request = ticket_pb2.AddTicketMessageRequest(
            ticket_id=str(ticket.id), body="It's still broken", attachments=[]
        )
        context = _context()

        response = await ticket_service.AddTicketMessage(request, context)

    assert response.ticket.id == str(ticket.id)
    mock_notify.assert_called_once()
    args, kwargs = mock_notify.call_args
    assert args[1] == [staff1.id, staff2.id]
    assert args[2] == "ticket_message_received"
    assert kwargs.get("workspace_id") is None
    assert mock_email.call_count == 2
    notified_emails = {call.kwargs["to"] for call in mock_email.call_args_list}
    assert notified_emails == {"support@aegis.ai", "technicien@aegis.ai"}

    # --- staff message -> notifies other workspace members, not self ---
    staff_service = TicketService(email_service=MagicMock(), minio_client=MagicMock())
    staff_service._session_factory = MagicMock()
    staff_db = MagicMock()
    staff_service._session_factory.return_value.__enter__.return_value = staff_db
    staff_service._session_factory.return_value.__exit__.return_value = False

    ticket2 = _make_ticket(w1)
    member1 = _staff_user("owner@client.com")
    member2 = _staff_user("viewer@client.com")

    staff_query_results = {SupportTicket: MagicMock(), User: MagicMock()}
    staff_query_results[SupportTicket].filter.return_value.first.return_value = ticket2
    staff_query_results[User].join.return_value.filter.return_value.all.return_value = [
        member1,
        member2,
    ]
    _wire_query(staff_db, staff_query_results)

    staff_author_id = str(uuid.uuid4())
    with patch("grpc_services.utils.get_identity") as mock_get_id, patch(
        "grpc_services.tickets.notify_users"
    ) as mock_notify_staff, patch(
        "grpc_services.tickets.send_ticket_notification_email"
    ) as mock_email_staff:
        mock_get_id.return_value = {
            "user_id": staff_author_id,
            "workspace_id": "",
            "role": "support",
        }
        request = ticket_pb2.AddTicketMessageRequest(
            ticket_id=str(ticket2.id), body="We're on it", attachments=[]
        )
        context = _context()

        response = await staff_service.AddTicketMessage(request, context)

    assert response.ticket.id == str(ticket2.id)
    mock_notify_staff.assert_called_once()
    args, kwargs = mock_notify_staff.call_args
    assert args[1] == [member1.id, member2.id]
    assert args[2] == "ticket_message_received"
    assert kwargs.get("workspace_id") == ticket2.workspace_id
    assert mock_email_staff.call_count == 2
    notified_emails = {call.kwargs["to"] for call in mock_email_staff.call_args_list}
    assert notified_emails == {"owner@client.com", "viewer@client.com"}
