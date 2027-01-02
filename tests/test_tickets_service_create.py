import uuid
from unittest.mock import AsyncMock, MagicMock, patch

import grpc
import pytest

import aegis.v2.ticket_pb2 as ticket_pb2
from grpc_services.tickets import TicketService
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
    context = AsyncMock(spec=grpc.aio.ServicerContext)
    return context


def _staff_user(role_email="support@aegis.ai"):
    return User(id=uuid.uuid4(), email=role_email)


@pytest.mark.asyncio
async def test_create_ticket_rejects_empty_body_no_attachments(ticket_service, mock_db):
    with patch("grpc_services.utils.get_identity") as mock_get_id:
        mock_get_id.return_value = {
            "user_id": str(uuid.uuid4()),
            "workspace_id": str(uuid.uuid4()),
            "role": "owner",
        }
        request = ticket_pb2.CreateTicketRequest(
            subject="Help", body="", attachments=[]
        )
        context = _context()
        context.abort.side_effect = grpc.aio.AbortError(
            grpc.StatusCode.INVALID_ARGUMENT, "empty"
        )

        with pytest.raises(grpc.aio.AbortError):
            await ticket_service.CreateTicket(request, context)

    context.abort.assert_called_once()
    assert context.abort.call_args.args[0] == grpc.StatusCode.INVALID_ARGUMENT
    mock_db.add.assert_not_called()


@pytest.mark.asyncio
async def test_create_ticket_rejects_missing_minio_object(ticket_service, mock_db):
    ticket_service.minio_client.object_exists.return_value = False

    with patch("grpc_services.utils.get_identity") as mock_get_id:
        mock_get_id.return_value = {
            "user_id": str(uuid.uuid4()),
            "workspace_id": str(uuid.uuid4()),
            "role": "owner",
        }
        request = ticket_pb2.CreateTicketRequest(
            subject="Help",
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
            await ticket_service.CreateTicket(request, context)

    context.abort.assert_called_once()
    assert context.abort.call_args.args[0] == grpc.StatusCode.INVALID_ARGUMENT
    ticket_service.minio_client.object_exists.assert_called_once_with(
        "tickets/missing.png"
    )
    mock_db.add.assert_not_called()


@pytest.mark.asyncio
async def test_create_ticket_success_notifies_internal_staff(ticket_service, mock_db):
    staff1 = _staff_user("support@aegis.ai")
    staff2 = _staff_user("technicien@aegis.ai")
    mock_db.query.return_value.filter.return_value.all.return_value = [
        staff1,
        staff2,
    ]

    with patch("grpc_services.utils.get_identity") as mock_get_id, patch(
        "grpc_services.tickets.notify_users"
    ) as mock_notify, patch(
        "grpc_services.tickets.send_ticket_notification_email"
    ) as mock_email:
        mock_get_id.return_value = {
            "user_id": str(uuid.uuid4()),
            "workspace_id": str(uuid.uuid4()),
            "role": "owner",
        }
        request = ticket_pb2.CreateTicketRequest(
            subject="Help", body="It's broken", attachments=[]
        )
        context = _context()

        response = await ticket_service.CreateTicket(request, context)

    assert response.ticket.subject == "Help"
    mock_notify.assert_called_once()
    args, kwargs = mock_notify.call_args
    assert args[1] == [staff1.id, staff2.id]
    assert args[2] == "ticket_created"
    assert kwargs.get("workspace_id") is None
    assert mock_email.call_count == 2
    notified_emails = {call.kwargs["to"] for call in mock_email.call_args_list}
    assert notified_emails == {"support@aegis.ai", "technicien@aegis.ai"}


@pytest.mark.asyncio
async def test_create_ticket_notify_failure_still_returns_success(
    ticket_service, mock_db
):
    mock_db.query.return_value.filter.return_value.all.return_value = []

    with patch("grpc_services.utils.get_identity") as mock_get_id, patch(
        "grpc_services.tickets.notify_users"
    ) as mock_notify, patch(
        "grpc_services.tickets.send_ticket_notification_email"
    ) as mock_email:
        mock_notify.side_effect = Exception("notification backend unavailable")
        mock_get_id.return_value = {
            "user_id": str(uuid.uuid4()),
            "workspace_id": str(uuid.uuid4()),
            "role": "owner",
        }
        request = ticket_pb2.CreateTicketRequest(
            subject="Help", body="It's broken", attachments=[]
        )
        context = _context()

        response = await ticket_service.CreateTicket(request, context)

    assert response.ticket.subject == "Help"
    context.abort.assert_not_called()
    mock_email.assert_not_called()
    # The ticket/message insert's commit must have happened despite the
    # later notify failure.
    assert mock_db.commit.call_count >= 1
    mock_db.rollback.assert_called_once()


@pytest.mark.asyncio
async def test_create_ticket_rejects_disallowed_content_type(ticket_service, mock_db):
    with patch("grpc_services.utils.get_identity") as mock_get_id:
        mock_get_id.return_value = {
            "user_id": str(uuid.uuid4()),
            "workspace_id": str(uuid.uuid4()),
            "role": "owner",
        }
        request = ticket_pb2.CreateTicketRequest(
            subject="Help",
            body="It's broken",
            attachments=[
                ticket_pb2.AttachmentInput(
                    object_name="tickets/doc.pdf",
                    content_type="application/pdf",
                    size_bytes=10,
                )
            ],
        )
        context = _context()
        context.abort.side_effect = grpc.aio.AbortError(
            grpc.StatusCode.INVALID_ARGUMENT, "unsupported content type"
        )

        with pytest.raises(grpc.aio.AbortError):
            await ticket_service.CreateTicket(request, context)

    context.abort.assert_called_once()
    assert context.abort.call_args.args[0] == grpc.StatusCode.INVALID_ARGUMENT
    ticket_service.minio_client.object_exists.assert_not_called()
    mock_db.add.assert_not_called()


@pytest.mark.asyncio
async def test_create_ticket_minio_error_maps_to_internal(ticket_service, mock_db):
    ticket_service.minio_client.object_exists.side_effect = Exception(
        "minio unreachable"
    )

    with patch("grpc_services.utils.get_identity") as mock_get_id:
        mock_get_id.return_value = {
            "user_id": str(uuid.uuid4()),
            "workspace_id": str(uuid.uuid4()),
            "role": "owner",
        }
        request = ticket_pb2.CreateTicketRequest(
            subject="Help",
            body="It's broken",
            attachments=[
                ticket_pb2.AttachmentInput(
                    object_name="tickets/a.png",
                    content_type="image/png",
                    size_bytes=10,
                )
            ],
        )
        context = _context()
        context.abort.side_effect = grpc.aio.AbortError(
            grpc.StatusCode.INTERNAL, "db error"
        )

        with pytest.raises(grpc.aio.AbortError):
            await ticket_service.CreateTicket(request, context)

    context.abort.assert_called_once()
    assert context.abort.call_args.args[0] == grpc.StatusCode.INTERNAL
    mock_db.add.assert_not_called()


@pytest.mark.asyncio
async def test_create_ticket_rejects_from_internal_role(ticket_service, mock_db):
    with patch("grpc_services.utils.get_identity") as mock_get_id:
        mock_get_id.return_value = {
            "user_id": str(uuid.uuid4()),
            "workspace_id": str(uuid.uuid4()),
            "role": "support",
        }
        request = ticket_pb2.CreateTicketRequest(
            subject="Help", body="It's broken", attachments=[]
        )
        context = _context()
        context.abort.side_effect = grpc.aio.AbortError(
            grpc.StatusCode.PERMISSION_DENIED, "staff"
        )

        with pytest.raises(grpc.aio.AbortError):
            await ticket_service.CreateTicket(request, context)

    context.abort.assert_called_once()
    assert context.abort.call_args.args[0] == grpc.StatusCode.PERMISSION_DENIED
    mock_db.add.assert_not_called()
