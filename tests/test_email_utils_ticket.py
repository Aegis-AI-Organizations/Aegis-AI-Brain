from unittest.mock import MagicMock

from utils.email_utils import send_ticket_notification_email


def test_send_ticket_notification_email_calls_service():
    mock_service = MagicMock()
    send_ticket_notification_email(
        to="client@example.com",
        ticket_subject="Can't reach my scan",
        message_preview="Hi, here is an update...",
        url="https://dashboard/support/abc",
        email_service=mock_service,
    )
    mock_service.send_email.assert_called_once()
    args = mock_service.send_email.call_args
    assert (
        args.kwargs.get("to", args.args[0] if args.args else None)
        == "client@example.com"
    )
