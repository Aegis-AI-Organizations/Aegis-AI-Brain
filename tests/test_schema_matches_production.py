"""Alembic is the single source of truth for Brain's schema.

Applies every migration to an empty PostgreSQL database and compares the result
with the schema running in production (tests/fixtures/production_schema.txt).
Requires BRAIN_SCHEMA_TEST_ADMIN_DSN, e.g.
postgresql://aegis_admin:secret@localhost:5432/postgres
"""

import os
import subprocess
import sys
import uuid
from pathlib import Path
from urllib.parse import urlparse

import psycopg
import pytest

ADMIN_DSN = os.environ.get("BRAIN_SCHEMA_TEST_ADMIN_DSN")
EXPECTED = Path(__file__).parent / "fixtures" / "production_schema.txt"

SCHEMA_QUERY = """
select 'COL '||table_name||'.'||column_name||' '||data_type
       ||coalesce('('||character_maximum_length||')','')
       ||' null='||is_nullable||' def='||coalesce(column_default,'-')
  from information_schema.columns
 where table_schema='public' and table_name<>'alembic_version'
union all
select 'IDX '||indexname||' '||regexp_replace(indexdef,'^CREATE (UNIQUE )?INDEX \\S+ ON ','')
  from pg_indexes where schemaname='public' and tablename<>'alembic_version'
union all
select 'CON '||conrelid::regclass::text||' '||conname||' '||pg_get_constraintdef(oid)
  from pg_constraint
 where connamespace='public'::regnamespace and conrelid::regclass::text<>'alembic_version'
union all
select 'ENUM '||t.typname||': '||string_agg(e.enumlabel,',' order by e.enumsortorder)
  from pg_type t join pg_enum e on e.enumtypid=t.oid group by t.typname
union all
select 'EXT '||extname from pg_extension
order by 1
"""


@pytest.fixture
def empty_database():
    db_name = f"brain_schema_{uuid.uuid4().hex[:12]}"
    with psycopg.connect(ADMIN_DSN, autocommit=True) as admin:
        admin.execute(f'CREATE DATABASE "{db_name}"')
    try:
        yield db_name
    finally:
        with psycopg.connect(ADMIN_DSN, autocommit=True) as admin:
            admin.execute(f'DROP DATABASE IF EXISTS "{db_name}" WITH (FORCE)')


@pytest.mark.skipif(not ADMIN_DSN, reason="BRAIN_SCHEMA_TEST_ADMIN_DSN not set")
def test_migrations_produce_the_production_schema(empty_database):
    dsn = urlparse(ADMIN_DSN)
    env = {
        **os.environ,
        "POSTGRES_USER": dsn.username,
        "POSTGRES_PASSWORD": dsn.password,
        "POSTGRES_DB": empty_database,
        "DB_HOST": f"{dsn.hostname}:{dsn.port or 5432}",
        "PYTHONPATH": "src",
    }
    subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        env=env,
        check=True,
        capture_output=True,
    )

    target_dsn = dsn._replace(path=f"/{empty_database}").geturl()
    with psycopg.connect(target_dsn) as conn:
        actual = [row[0] for row in conn.execute(SCHEMA_QUERY)]

    assert actual == EXPECTED.read_text().splitlines()
