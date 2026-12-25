"""Add TOTP columns to users.

Revision ID: 20261228_0001
Revises: 20261227_0001
"""

import sqlalchemy as sa
from alembic import op


revision = "20261228_0001"
down_revision = "20261227_0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "users",
        sa.Column("totp_secret_encrypted", sa.LargeBinary(), nullable=True),
    )
    op.add_column(
        "users",
        sa.Column("totp_enabled_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "users",
        sa.Column("totp_last_used_step", sa.Integer(), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("users", "totp_last_used_step")
    op.drop_column("users", "totp_enabled_at")
    op.drop_column("users", "totp_secret_encrypted")
