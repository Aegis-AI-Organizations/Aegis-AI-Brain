from models import (
    SupportTicket,
    SupportTicketAttachment,
    SupportTicketMessage,
    SupportTicketStatus,
)


def test_support_ticket_table_name():
    assert SupportTicket.__tablename__ == "support_tickets"


def test_support_ticket_message_table_name():
    assert SupportTicketMessage.__tablename__ == "support_ticket_messages"


def test_support_ticket_attachment_table_name():
    assert SupportTicketAttachment.__tablename__ == "support_ticket_attachments"


def test_support_ticket_columns():
    columns = set(SupportTicket.__table__.columns.keys())
    assert {
        "id",
        "workspace_id",
        "created_by",
        "subject",
        "status",
        "created_at",
        "updated_at",
    } <= columns
    assert SupportTicket.__table__.c.workspace_id.foreign_keys
    assert SupportTicket.__table__.c.created_by.foreign_keys


def test_support_ticket_message_columns():
    columns = set(SupportTicketMessage.__table__.columns.keys())
    assert {"id", "ticket_id", "author_id", "body", "created_at"} <= columns
    assert SupportTicketMessage.__table__.c.ticket_id.foreign_keys
    assert SupportTicketMessage.__table__.c.author_id.foreign_keys


def test_support_ticket_attachment_columns():
    columns = set(SupportTicketAttachment.__table__.columns.keys())
    assert {
        "id",
        "message_id",
        "object_name",
        "content_type",
        "size_bytes",
        "created_at",
    } <= columns
    assert SupportTicketAttachment.__table__.c.message_id.foreign_keys


def test_support_ticket_status_enum_values():
    assert {status.value for status in SupportTicketStatus} == {
        "open",
        "in_progress",
        "resolved",
        "closed",
    }
