"""Add security_recovery_requests table.

Revision ID: 20261231_0001
Revises: 20261230_0001
"""

import sqlalchemy as sa
from alembic import op


revision = "20261231_0001"
down_revision = "20261230_0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "security_recovery_requests",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column(
            "user_id",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("token_hash", sa.String(255), nullable=False, unique=True),
        sa.Column("executable_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("cancelled_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.Column("requested_ip", sa.String(64), nullable=True),
    )
    op.create_index(
        "ix_security_recovery_requests_user_id",
        "security_recovery_requests",
        ["user_id"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_security_recovery_requests_user_id",
        table_name="security_recovery_requests",
    )
    op.drop_table("security_recovery_requests")
