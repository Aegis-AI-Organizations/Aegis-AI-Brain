"""Reconcile the Alembic schema with the schema actually deployed by db-init.

Until now the Infra db-init Job (init.sql) created Brain's tables and Brain only
ran `alembic stamp head`. The two definitions drifted: Alembic lacked
scans.company_id, 14 indexes, UUID server defaults, and used integer/json/
timestamp where production uses bigint/jsonb/timestamptz.

Every statement is idempotent so this converges both a fresh Alembic database
and an existing production database (already in the init.sql shape, where it is
a no-op) to the same schema. From here on Alembic is the single source of truth.

Revision ID: 20261129_0004
Revises: 20261106_0003
"""

from typing import Sequence, Union

from alembic import op


revision: str = "20261129_0004"
down_revision: Union[str, Sequence[str], None] = "20261106_0003"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


UUID_TABLES = (
    "agents",
    "audit_logs",
    "companies",
    "evidences",
    "licenses",
    "onboarding_invitations",
    "refresh_tokens",
    "scans",
    "token_ledger",
    "users",
    "vulnerabilities",
)

INDEXES = {
    "idx_agents_company_id": "agents (company_id)",
    "idx_agents_status": "agents (status)",
    "idx_audit_logs_company_id": "audit_logs (company_id)",
    "idx_audit_logs_timestamp": 'audit_logs ("timestamp")',
    "idx_audit_logs_user_id": "audit_logs (user_id)",
    "idx_evidences_vulnerability_id": "evidences (vulnerability_id)",
    "idx_onboarding_invitations_expires_at": "onboarding_invitations (expires_at)",
    "idx_onboarding_invitations_user_id": "onboarding_invitations (user_id)",
    "idx_refresh_tokens_user_id": "refresh_tokens (user_id)",
    "idx_scans_company_id": "scans (company_id)",
    "idx_scans_started_at": "scans (started_at)",
    "idx_scans_status": "scans (status)",
    "idx_token_ledger_company_id": "token_ledger (company_id)",
    "idx_token_ledger_created_at": "token_ledger (created_at)",
    "idx_users_company_id": "users (company_id)",
    "idx_vulnerabilities_scan_id": "vulnerabilities (scan_id)",
}


def _add_constraint_if_missing(table: str, name: str, definition: str) -> None:
    op.execute(
        f"""
        DO $$ BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = '{name}') THEN
                ALTER TABLE {table} ADD CONSTRAINT {name} {definition};
            END IF;
        END $$;
        """
    )


def upgrade() -> None:
    # seed.sql relies on pgcrypto (digest, crypt, gen_salt).
    op.execute("CREATE EXTENSION IF NOT EXISTS pgcrypto")

    for table in UUID_TABLES:
        op.execute(f"ALTER TABLE {table} ALTER COLUMN id SET DEFAULT gen_random_uuid()")

    op.execute(
        """
        ALTER TABLE agents
            ALTER COLUMN created_at DROP NOT NULL,
            ALTER COLUMN last_seen DROP NOT NULL,
            ALTER COLUMN last_seen DROP DEFAULT,
            ALTER COLUMN name SET NOT NULL,
            ALTER COLUMN status DROP NOT NULL,
            ALTER COLUMN token_hash TYPE VARCHAR(255)
        """
    )
    op.execute(
        """
        ALTER TABLE audit_logs
            ALTER COLUMN details TYPE JSONB USING details::jsonb,
            ALTER COLUMN "timestamp" TYPE TIMESTAMPTZ,
            ALTER COLUMN "timestamp" SET DEFAULT CURRENT_TIMESTAMP,
            ALTER COLUMN user_id SET NOT NULL
        """
    )
    op.execute(
        """
        ALTER TABLE companies
            ALTER COLUMN created_at DROP NOT NULL,
            ALTER COLUMN is_active DROP NOT NULL,
            ALTER COLUMN token_balance TYPE BIGINT
        """
    )
    for table in ("evidences", "licenses", "vulnerabilities"):
        column = {"evidences": "captured_at", "vulnerabilities": "discovered_at"}.get(
            table, "created_at"
        )
        op.execute(f"ALTER TABLE {table} ALTER COLUMN {column} DROP NOT NULL")
    op.execute(
        """
        ALTER TABLE refresh_tokens
            ALTER COLUMN created_at DROP NOT NULL,
            ALTER COLUMN revoked DROP NOT NULL
        """
    )
    op.execute("ALTER TABLE scans ADD COLUMN IF NOT EXISTS company_id UUID")
    op.execute(
        """
        ALTER TABLE scans
            ALTER COLUMN company_id SET NOT NULL,
            ALTER COLUMN started_at DROP NOT NULL
        """
    )
    op.execute("ALTER TABLE token_ledger ALTER COLUMN amount TYPE BIGINT")
    op.execute(
        """
        ALTER TABLE users
            ALTER COLUMN created_at DROP NOT NULL,
            ALTER COLUMN is_active DROP NOT NULL
        """
    )

    _add_constraint_if_missing(
        "scans",
        "scans_company_id_fkey",
        "FOREIGN KEY (company_id) REFERENCES companies(id) ON DELETE CASCADE",
    )
    _add_constraint_if_missing(
        "agents", "agents_company_id_name_key", "UNIQUE (company_id, name)"
    )
    op.execute(
        """
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'fk_companies_owner_id_users') THEN
                ALTER TABLE companies
                    RENAME CONSTRAINT fk_companies_owner_id_users TO fk_companies_owner;
            END IF;
        END $$;
        """
    )
    # users.company_id must cascade like in production, not SET NULL.
    op.execute("ALTER TABLE users DROP CONSTRAINT IF EXISTS users_company_id_fkey")
    op.execute(
        "ALTER TABLE users ADD CONSTRAINT users_company_id_fkey "
        "FOREIGN KEY (company_id) REFERENCES companies(id) ON DELETE CASCADE"
    )

    for name in (
        "ix_audit_logs_company_id",
        "ix_audit_logs_timestamp",
        "ix_audit_logs_user_id",
    ):
        op.execute(f"DROP INDEX IF EXISTS {name}")
    for name, target in INDEXES.items():
        op.execute(f"CREATE INDEX IF NOT EXISTS {name} ON {target}")


def downgrade() -> None:
    raise NotImplementedError(
        "20261129_0004 reconciles drifted schemas and cannot be safely reverted."
    )
