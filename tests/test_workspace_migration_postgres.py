"""Run with TEST_POSTGRES_URL against a disposable PostgreSQL database."""

import os
from uuid import uuid4

import pytest
import sqlalchemy as sa
from alembic import command
from alembic.config import Config


@pytest.mark.skipif(
    not os.getenv("TEST_POSTGRES_URL"), reason="requires disposable PostgreSQL"
)
def test_workspace_migration_preserves_resources_and_backfills_members():
    source_url = sa.make_url(os.environ["TEST_POSTGRES_URL"])
    database = f"workspace_migration_{uuid4().hex}"
    url = source_url.set(database=database)
    admin = sa.create_engine(
        source_url.set(database="postgres"), isolation_level="AUTOCOMMIT"
    )
    with admin.connect() as connection:
        connection.exec_driver_sql(f'CREATE DATABASE "{database}"')
    engine = sa.create_engine(url)
    config = Config("alembic.ini")
    migration_env = {
        "POSTGRES_HOST": url.host,
        "POSTGRES_PORT": str(url.port),
        "POSTGRES_USER": url.username,
        "POSTGRES_PASSWORD": url.password,
        "POSTGRES_DB": url.database,
    }
    original = {key: os.environ.get(key) for key in migration_env}
    os.environ.update(migration_env)
    try:
        command.upgrade(config, "20260525_0001")
        company, ownerless, owner, member, unassigned, pending, scan, agent, ledger = (
            uuid4() for _ in range(9)
        )
        with engine.begin() as connection:
            connection.execute(
                sa.text(
                    "INSERT INTO companies(id, name, token_balance) VALUES (:id, 'Acme', 37)"
                ),
                {"id": company},
            )
            connection.execute(
                sa.text(
                    "INSERT INTO companies(id, name, token_balance) VALUES (:id, 'Orphan', 0)"
                ),
                {"id": ownerless},
            )
            for user_id, email, workspace_id, role, status in (
                (owner, "owner@example.com", None, "viewer", "active"),
                (member, "member@example.com", company, "operateur", "active"),
                (unassigned, "solo@example.com", None, "viewer", "active"),
                (pending, "pending@example.com", None, "viewer", "pending_activation"),
            ):
                connection.execute(
                    sa.text(
                        "INSERT INTO users(id,email,password_hash,workspace_id,role,activation_status) "
                        "VALUES (:id,:email,'hash',:workspace_id,:role,:status)"
                    ),
                    dict(
                        id=user_id,
                        email=email,
                        workspace_id=workspace_id,
                        role=role,
                        status=status,
                    ),
                )
            connection.execute(
                sa.text("UPDATE companies SET owner_id=:owner WHERE id=:company"),
                dict(owner=owner, company=company),
            )
            connection.execute(
                sa.text(
                    "INSERT INTO scans(id, temporal_workflow_id, target_image) "
                    "VALUES (:id, 'workflow', 'image')"
                ),
                {"id": scan},
            )
            connection.execute(
                sa.text("INSERT INTO agents(id, workspace_id) VALUES (:id,:company)"),
                dict(id=agent, company=company),
            )
            connection.execute(
                sa.text(
                    "INSERT INTO token_ledger(id, workspace_id, amount, reason, scan_id) "
                    "VALUES (:id,:company,37,'legacy',:scan)"
                ),
                dict(id=ledger, company=company, scan=scan),
            )
        command.upgrade(config, "head")
        with engine.begin() as connection:
            memberships = connection.execute(
                sa.text(
                    "SELECT user_id, workspace_id, role FROM workspace_memberships "
                    "ORDER BY user_id"
                )
            ).all()
            assert (owner, company, "owner") in memberships
            assert (member, company, "operateur") in memberships
            solo = [entry for entry in memberships if entry[0] == unassigned]
            assert len(solo) == 1 and solo[0][2] == "owner"
            assert all(entry[0] != pending for entry in memberships)
            assert connection.execute(
                sa.text("SELECT owner_id, visibility FROM companies WHERE id=:id"),
                {"id": ownerless},
            ).one() == (None, "private")
            assert connection.execute(
                sa.text("SELECT visibility, token_balance FROM companies WHERE id=:id"),
                {"id": company},
            ).one() == ("shared", 37)
            assert (
                connection.execute(
                    sa.text("SELECT token_balance FROM companies WHERE id=:id"),
                    {"id": solo[0][1]},
                ).scalar_one()
                == 0
            )
            assert (
                connection.execute(
                    sa.text("SELECT count(*) FROM token_ledger")
                ).scalar_one()
                == 1
            )
            assert (
                connection.execute(
                    sa.text("SELECT workspace_id FROM agents WHERE id=:id"),
                    {"id": agent},
                ).scalar_one()
                == company
            )
            assert connection.execute(
                sa.text("SELECT workspace_id, scan_id FROM token_ledger WHERE id=:id"),
                {"id": ledger},
            ).one() == (company, scan)
            before_retry = (
                connection.execute(
                    sa.text("SELECT count(*) FROM companies")
                ).scalar_one(),
                connection.execute(
                    sa.text("SELECT count(*) FROM workspace_memberships")
                ).scalar_one(),
            )
        command.upgrade(config, "head")
        with engine.connect() as connection:
            assert (
                connection.execute(
                    sa.text("SELECT count(*) FROM companies")
                ).scalar_one(),
                connection.execute(
                    sa.text("SELECT count(*) FROM workspace_memberships")
                ).scalar_one(),
            ) == before_retry
        with engine.begin() as connection:
            duplicate = uuid4()
            connection.execute(
                sa.text(
                    "INSERT INTO companies(id,name,owner_id) VALUES (:id,'Acme',:owner)"
                ),
                dict(id=duplicate, owner=unassigned),
            )
        with pytest.raises(RuntimeError, match="Cannot downgrade"):
            command.downgrade(config, "20260525_0001")
        with engine.connect() as connection:
            assert (
                connection.execute(
                    sa.text("SELECT version_num FROM alembic_version")
                ).scalar_one()
                == "20261216_0002"
            )
        with engine.begin() as connection:
            connection.execute(
                sa.text("DELETE FROM companies WHERE id=:id"), {"id": duplicate}
            )
            connection.execute(
                sa.text("DELETE FROM companies WHERE id=:id"), {"id": solo[0][1]}
            )
            connection.execute(
                sa.text("UPDATE users SET workspace_id=:company WHERE id=:owner"),
                dict(company=company, owner=owner),
            )
        with pytest.raises(RuntimeError, match="Cannot downgrade"):
            command.downgrade(config, "20260525_0001")
        with engine.begin() as connection:
            connection.execute(
                sa.text("UPDATE users SET role='owner' WHERE id=:owner"),
                {"owner": owner},
            )
            invitation = uuid4()
            connection.execute(
                sa.text(
                    "INSERT INTO workspace_invitations(id, workspace_id, email, role, token_hash, expires_at, invited_by) "
                    "VALUES (:id, :company, 'invite@example.com', 'viewer', 'hash', now() + interval '1 day', :owner)"
                ),
                dict(id=invitation, company=company, owner=owner),
            )
        with pytest.raises(RuntimeError, match="Cannot downgrade"):
            command.downgrade(config, "20260525_0001")
        with engine.begin() as connection:
            assert (
                connection.execute(
                    sa.text("SELECT count(*) FROM workspace_invitations WHERE id=:id"),
                    {"id": invitation},
                ).scalar_one()
                == 1
            )
            connection.execute(
                sa.text("DELETE FROM workspace_invitations WHERE id=:id"),
                {"id": invitation},
            )
        command.downgrade(config, "20260525_0001")
    finally:
        engine.dispose()
        for key, value in original.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        with admin.connect() as connection:
            connection.exec_driver_sql(f'DROP DATABASE "{database}"')
        admin.dispose()
