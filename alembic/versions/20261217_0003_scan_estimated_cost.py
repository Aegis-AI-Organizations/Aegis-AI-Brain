"""Add estimated_cost column to scans for token billing.

Revision ID: 20261217_0003
Revises: 20261216_0002
"""

from alembic import op
import sqlalchemy as sa


revision = "20261217_0003"
down_revision = "20261216_0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "scans",
        sa.Column(
            "estimated_cost", sa.Integer(), nullable=False, server_default=sa.text("0")
        ),
    )


def downgrade() -> None:
    op.drop_column("scans", "estimated_cost")
