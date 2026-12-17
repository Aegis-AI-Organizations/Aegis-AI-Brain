"""Add a partial unique index on token_ledger(scan_id, reason) for idempotent refunds.

Revision ID: 20261217_0004
Revises: 20261217_0003
"""

from alembic import op
import sqlalchemy as sa


revision = "20261217_0004"
down_revision = "20261217_0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index(
        "ix_token_ledger_scan_id_reason_unique",
        "token_ledger",
        ["scan_id", "reason"],
        unique=True,
        postgresql_where=sa.text("scan_id IS NOT NULL"),
    )


def downgrade() -> None:
    op.drop_index("ix_token_ledger_scan_id_reason_unique", table_name="token_ledger")
