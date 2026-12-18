"""Rename companies table, company_id columns, and their constraints/indexes to workspace.

Revision ID: 20261217_0005
Revises: 20261217_0004
"""

from alembic import op


revision = "20261217_0005"
down_revision = "20261217_0004"
branch_labels = None
depends_on = None

# Tables with a company_id FK column whose auto-named constraint follows
# Postgres's default "<table>_company_id_fkey" convention.
_FK_TABLES = (
    "agents",
    "scans",
    "token_ledger",
    "users",
    "workspace_memberships",
    "workspace_invitations",
)

# Plain indexes on company_id outside the FK tables' auto-named constraints,
# confirmed by introspecting the local database (names do not all follow one
# convention - audit_logs uses "idx_", workspace_memberships/invitations use "ix_").
_INDEXES = (
    ("idx_agents_company_id", "idx_agents_workspace_id", "agents"),
    ("idx_audit_logs_company_id", "idx_audit_logs_workspace_id", "audit_logs"),
    ("idx_scans_company_id", "idx_scans_workspace_id", "scans"),
    ("idx_token_ledger_company_id", "idx_token_ledger_workspace_id", "token_ledger"),
    ("idx_users_company_id", "idx_users_workspace_id", "users"),
    (
        "ix_workspace_memberships_company_id",
        "ix_workspace_memberships_workspace_id",
        "workspace_memberships",
    ),
    (
        "ix_workspace_invitations_company_id",
        "ix_workspace_invitations_workspace_id",
        "workspace_invitations",
    ),
    (
        "agents_company_id_name_key",
        "agents_workspace_id_name_key",
        "agents",
    ),
)


def upgrade() -> None:
    op.rename_table("companies", "workspaces")
    op.execute(
        "ALTER TABLE workspaces RENAME CONSTRAINT companies_pkey TO workspaces_pkey"
    )
    op.execute(
        "ALTER TABLE workspaces RENAME CONSTRAINT companies_deployment_token_key "
        "TO workspaces_deployment_token_key"
    )
    op.execute(
        "ALTER TABLE workspaces RENAME CONSTRAINT ck_companies_visibility "
        "TO ck_workspaces_visibility"
    )
    op.execute(
        "ALTER TABLE workspaces RENAME CONSTRAINT fk_companies_owner TO fk_workspaces_owner"
    )

    for table in _FK_TABLES:
        op.alter_column(table, "company_id", new_column_name="workspace_id")
        op.execute(
            f"ALTER TABLE {table} RENAME CONSTRAINT {table}_company_id_fkey "
            f"TO {table}_workspace_id_fkey"
        )

    op.alter_column("audit_logs", "company_id", new_column_name="workspace_id")

    for old_name, new_name, _table in _INDEXES:
        op.execute(f"ALTER INDEX {old_name} RENAME TO {new_name}")


def downgrade() -> None:
    for old_name, new_name, _table in _INDEXES:
        op.execute(f"ALTER INDEX {new_name} RENAME TO {old_name}")

    op.alter_column("audit_logs", "workspace_id", new_column_name="company_id")

    for table in reversed(_FK_TABLES):
        op.execute(
            f"ALTER TABLE {table} RENAME CONSTRAINT {table}_workspace_id_fkey "
            f"TO {table}_company_id_fkey"
        )
        op.alter_column(table, "workspace_id", new_column_name="company_id")

    op.execute(
        "ALTER TABLE workspaces RENAME CONSTRAINT fk_workspaces_owner TO fk_companies_owner"
    )
    op.execute(
        "ALTER TABLE workspaces RENAME CONSTRAINT ck_workspaces_visibility "
        "TO ck_companies_visibility"
    )
    op.execute(
        "ALTER TABLE workspaces RENAME CONSTRAINT workspaces_deployment_token_key "
        "TO companies_deployment_token_key"
    )
    op.execute(
        "ALTER TABLE workspaces RENAME CONSTRAINT workspaces_pkey TO companies_pkey"
    )
    op.rename_table("workspaces", "companies")
