"""Add missing company_id column to scans.

The scans table has never carried a company_id column, even though
grpc_services/scans.py has always read and written it (INSERT, WHERE,
JOIN). This migration backfills the schema to match the code.

Revision ID: 20261216_0003
Revises: 20261216_0002
"""

from alembic import op
import sqlalchemy as sa


revision = "20261216_0003"
down_revision = "20261216_0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "scans",
        sa.Column("company_id", sa.UUID(), nullable=True),
    )
    op.create_foreign_key(
        "fk_scans_company_id_companies",
        "scans",
        "companies",
        ["company_id"],
        ["id"],
        ondelete="CASCADE",
    )
    op.create_index("ix_scans_company_id", "scans", ["company_id"])


def downgrade() -> None:
    op.drop_index("ix_scans_company_id", table_name="scans")
    op.drop_constraint("fk_scans_company_id_companies", "scans", type_="foreignkey")
    op.drop_column("scans", "company_id")
