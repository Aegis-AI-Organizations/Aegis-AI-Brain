"""Add workspace memberships without changing existing resource ownership.

Revision ID: 20261216_0002
Revises: 20261129_0004
"""

from uuid import uuid4

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision = "20261216_0002"
down_revision = "20261129_0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "companies",
        sa.Column(
            "visibility",
            sa.String(10),
            server_default=sa.text("'private'"),
            nullable=False,
        ),
    )
    op.create_check_constraint(
        "ck_companies_visibility",
        "companies",
        "visibility IN ('private', 'shared')",
    )
    op.drop_constraint("companies_name_key", "companies", type_="unique")
    op.create_table(
        "workspace_memberships",
        sa.Column("user_id", sa.UUID(), nullable=False),
        sa.Column("company_id", sa.UUID(), nullable=False),
        sa.Column(
            "role", postgresql.ENUM(name="user_role", create_type=False), nullable=False
        ),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["company_id"], ["companies.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("user_id", "company_id"),
    )
    op.create_index(
        "ix_workspace_memberships_company_id",
        "workspace_memberships",
        ["company_id"],
    )
    op.create_table(
        "workspace_invitations",
        sa.Column("id", sa.UUID(), primary_key=True),
        sa.Column("company_id", sa.UUID(), nullable=False),
        sa.Column("email", sa.String(255), nullable=False),
        sa.Column(
            "role", postgresql.ENUM(name="user_role", create_type=False), nullable=False
        ),
        sa.Column("token_hash", sa.String(255), nullable=False, unique=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True)),
        sa.Column("invited_by", sa.UUID(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["company_id"], ["companies.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["invited_by"], ["users.id"], ondelete="CASCADE"),
    )
    op.create_index(
        "ix_workspace_invitations_company_id", "workspace_invitations", ["company_id"]
    )
    connection = op.get_bind()
    connection.execute(
        sa.text(
            """
            INSERT INTO workspace_memberships (user_id, company_id, role)
            SELECT id, company_id, role FROM users WHERE company_id IS NOT NULL
            ON CONFLICT (user_id, company_id) DO NOTHING
            """
        )
    )
    connection.execute(
        sa.text(
            """
            INSERT INTO workspace_memberships (user_id, company_id, role)
            SELECT owner_id, id, 'owner'::user_role FROM companies
            WHERE owner_id IS NOT NULL
            ON CONFLICT (user_id, company_id) DO UPDATE SET role = 'owner'::user_role
            """
        )
    )
    connection.execute(
        sa.text(
            """
            UPDATE companies SET visibility = 'shared'
            WHERE id IN (
                SELECT company_id FROM workspace_memberships
                GROUP BY company_id HAVING count(*) > 1
            )
            """
        )
    )
    missing = connection.execute(
        sa.text(
            """
            SELECT id, email FROM users u WHERE is_active = true
            AND activation_status = 'active'
            AND NOT EXISTS (
                SELECT 1 FROM workspace_memberships m WHERE m.user_id = u.id
            )
            """
        )
    ).all()
    for user_id, email in missing:
        company_id = uuid4()
        connection.execute(
            sa.text(
                """
                INSERT INTO companies (id, name, owner_id, visibility, token_balance)
                VALUES (:id, :name, :owner_id, 'private', 0)
                """
            ),
            {"id": company_id, "name": email[:255], "owner_id": user_id},
        )
        connection.execute(
            sa.text(
                """
                INSERT INTO workspace_memberships (user_id, company_id, role)
                VALUES (:user_id, :company_id, 'owner'::user_role)
                """
            ),
            {"user_id": user_id, "company_id": company_id},
        )
    # Inventory legacy anomalies without changing the existing user or resource IDs.
    orphaned = connection.execute(
        sa.text("SELECT count(*) FROM companies WHERE owner_id IS NULL")
    ).scalar_one()
    pending = connection.execute(
        sa.text(
            "SELECT count(*) FROM users WHERE activation_status = 'pending_activation'"
        )
    ).scalar_one()
    print(
        f"workspace migration: {orphaned} ownerless companies, {pending} pending accounts, {len(missing)} new private workspaces"
    )


def downgrade() -> None:
    connection = op.get_bind()
    unsafe = connection.execute(
        sa.text(
            """
            SELECT EXISTS (
                SELECT 1 FROM workspace_memberships m
                LEFT JOIN users u ON u.id = m.user_id
                 WHERE u.company_id IS DISTINCT FROM m.company_id
                    OR u.role IS DISTINCT FROM m.role
             ) OR EXISTS (
                 SELECT 1 FROM companies GROUP BY name HAVING count(*) > 1
             ) OR EXISTS (
                 SELECT 1 FROM workspace_invitations
             )
            """
        )
    ).scalar_one()
    if unsafe:
        raise RuntimeError(
            "Cannot downgrade: workspace memberships or names cannot be represented by the legacy schema"
        )
    op.drop_index(
        "ix_workspace_invitations_company_id", table_name="workspace_invitations"
    )
    op.drop_table("workspace_invitations")
    op.drop_index(
        "ix_workspace_memberships_company_id", table_name="workspace_memberships"
    )
    op.drop_table("workspace_memberships")
    op.create_unique_constraint("companies_name_key", "companies", ["name"])
    op.drop_constraint("ck_companies_visibility", "companies", type_="check")
    op.drop_column("companies", "visibility")
