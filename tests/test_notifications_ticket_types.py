from services.notifications import NOTIFICATION_TYPES, USER_LEVEL_TYPES


def test_ticket_notification_types_registered():
    assert {"ticket_created", "ticket_message_received"} <= NOTIFICATION_TYPES
    assert {"ticket_created", "ticket_message_received"} <= USER_LEVEL_TYPES
