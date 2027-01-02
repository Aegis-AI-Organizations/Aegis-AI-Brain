"""Add support ticket tables.

Revision ID: 20261231_0002
Revises: 20261231_0001
"""

import sqlalchemy as sa
from alembic import op


revision = "20261231_0002"
down_revision = "20261231_0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "support_tickets",
        sa.Column(
            "id",
            sa.Uuid(),
            primary_key=True,
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column(
            "workspace_id",
            sa.Uuid(),
            sa.ForeignKey("workspaces.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "created_by",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("subject", sa.String(255), nullable=False),
        sa.Column(
            "status",
            sa.Enum(
                "open",
                "in_progress",
                "resolved",
                "closed",
                name="support_ticket_status",
            ),
            nullable=False,
            server_default=sa.text("'open'"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
    )
    op.create_index(
        "ix_support_tickets_workspace_id_created_at",
        "support_tickets",
        ["workspace_id", "created_at"],
    )
    op.create_index(
        "ix_support_tickets_status",
        "support_tickets",
        ["status"],
    )

    op.create_table(
        "support_ticket_messages",
        sa.Column(
            "id",
            sa.Uuid(),
            primary_key=True,
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column(
            "ticket_id",
            sa.Uuid(),
            sa.ForeignKey("support_tickets.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "author_id",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
    )
    op.create_index(
        "ix_support_ticket_messages_ticket_id_created_at",
        "support_ticket_messages",
        ["ticket_id", "created_at"],
    )

    op.create_table(
        "support_ticket_attachments",
        sa.Column(
            "id",
            sa.Uuid(),
            primary_key=True,
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column(
            "message_id",
            sa.Uuid(),
            sa.ForeignKey("support_ticket_messages.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("object_name", sa.String(512), nullable=False),
        sa.Column("content_type", sa.String(100), nullable=False),
        sa.Column("size_bytes", sa.BigInteger(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
    )
    op.create_index(
        "ix_support_ticket_attachments_message_id",
        "support_ticket_attachments",
        ["message_id"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_support_ticket_attachments_message_id",
        table_name="support_ticket_attachments",
    )
    op.drop_table("support_ticket_attachments")

    op.drop_index(
        "ix_support_ticket_messages_ticket_id_created_at",
        table_name="support_ticket_messages",
    )
    op.drop_table("support_ticket_messages")

    op.drop_index(
        "ix_support_tickets_status",
        table_name="support_tickets",
    )
    op.drop_index(
        "ix_support_tickets_workspace_id_created_at",
        table_name="support_tickets",
    )
    op.drop_table("support_tickets")

    sa.Enum(name="support_ticket_status").drop(op.get_bind(), checkfirst=True)
