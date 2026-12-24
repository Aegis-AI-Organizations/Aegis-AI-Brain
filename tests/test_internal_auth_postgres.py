"""Run with TEST_POSTGRES_URL against a disposable PostgreSQL database.

Proves that _verify_token_db_sync's expiry comparison actually enforces
agent-token expiry against a real database, rather than only asserting on
the literal text of the SQL (as the mocked-cursor tests in
test_internal_auth.py do). A reversed comparison, a wrong column name, or
incorrect NULL handling would all be caught here.
"""

import os
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import psycopg
import pytest
import sqlalchemy as sa
from alembic import command
from alembic.config import Config
from sqlalchemy.orm import sessionmaker

from grpc_services.internal_auth import InternalAuthService
from models.workspace import Workspace
from utils.token_utils import hash_token

pytestmark = pytest.mark.skipif(
    not os.getenv("TEST_POSTGRES_URL"), reason="requires disposable PostgreSQL"
)

AGENT_TOKEN = "ag_" + "A" * 43


@pytest.fixture
def pg_session_factory():
    source_url = sa.make_url(os.environ["TEST_POSTGRES_URL"])
    database = f"internal_auth_{uuid.uuid4().hex}"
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
        command.upgrade(config, "head")
        yield sessionmaker(engine, expire_on_commit=False)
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


def _raw_connection(pg_session_factory):
    """Opens a fresh psycopg connection to the disposable test database, the
    same way get_db_connection() does, so _verify_token_db_sync runs its real
    SQL against the real database instead of a mocked cursor."""
    url = pg_session_factory.kw["bind"].url
    return psycopg.connect(
        host=url.host,
        port=url.port,
        dbname=url.database,
        user=url.username,
        password=url.password,
    )


def _create_workspace(pg_session_factory, expires_at):
    workspace_id = uuid.uuid4()
    with pg_session_factory() as db:
        db.add(
            Workspace(
                id=workspace_id,
                name="agent-workspace",
                deployment_token=hash_token(AGENT_TOKEN),
                deployment_token_expires_at=expires_at,
            )
        )
        db.commit()
    return str(workspace_id)


def _verify_against_test_db(pg_session_factory):
    service = InternalAuthService()
    with patch(
        "grpc_services.internal_auth.get_db_connection",
        side_effect=lambda: _raw_connection(pg_session_factory),
    ):
        return service._verify_token_db_sync(AGENT_TOKEN)


def test_verify_token_rejects_past_expiry(pg_session_factory):
    _create_workspace(
        pg_session_factory, datetime.now(timezone.utc) - timedelta(minutes=5)
    )

    assert _verify_against_test_db(pg_session_factory) is None


def test_verify_token_accepts_future_expiry(pg_session_factory):
    workspace_id = _create_workspace(
        pg_session_factory, datetime.now(timezone.utc) + timedelta(minutes=5)
    )

    assert _verify_against_test_db(pg_session_factory) == workspace_id


def test_verify_token_rejects_null_expiry(pg_session_factory):
    """A workspace with a deployment_token but no expiry set (e.g. a row
    written before the expiry column was enforced) must fail closed."""
    _create_workspace(pg_session_factory, None)

    assert _verify_against_test_db(pg_session_factory) is None
