"""Add deployment_token_expires_at to workspaces for agent token expiry.

Revision ID: 20261223_0007
Revises: 20261219_0006
"""

from alembic import op
import sqlalchemy as sa


revision = "20261223_0007"
down_revision = "20261219_0006"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "workspaces",
        sa.Column(
            "deployment_token_expires_at", sa.DateTime(timezone=True), nullable=True
        ),
    )


def downgrade() -> None:
    op.drop_column("workspaces", "deployment_token_expires_at")
