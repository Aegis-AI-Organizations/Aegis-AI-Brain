"""Add recovery_codes table.

Revision ID: 20261229_0001
Revises: 20261228_0001
"""

import sqlalchemy as sa
from alembic import op


revision = "20261229_0001"
down_revision = "20261228_0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "recovery_codes",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column(
            "user_id",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("code_hash", sa.String(64), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
    )
    op.create_index(
        "ix_recovery_codes_user_hash",
        "recovery_codes",
        ["user_id", "code_hash"],
        unique=True,
    )


def downgrade() -> None:
    op.drop_index("ix_recovery_codes_user_hash", table_name="recovery_codes")
    op.drop_table("recovery_codes")
