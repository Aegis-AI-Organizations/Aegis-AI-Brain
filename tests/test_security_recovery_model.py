from datetime import datetime, timedelta, timezone
from pathlib import Path

from models import SecurityRecoveryRequest


def _req(**kw):
    now = datetime.now(timezone.utc)
    base = dict(
        token_hash="h",
        executable_at=now + timedelta(hours=72),
        expires_at=now + timedelta(days=7),
    )
    base.update(kw)
    return SecurityRecoveryRequest(**base)


def test_fresh_request_is_pending():
    r = _req()
    assert not r.is_cancelled and not r.is_completed
    assert not r.is_expired and not r.is_ready


def test_ready_exactly_at_executable_at_not_before():
    now = datetime.now(timezone.utc)
    assert _req(executable_at=now - timedelta(seconds=1)).is_ready
    assert not _req(executable_at=now + timedelta(seconds=30)).is_ready


def test_expired_is_never_ready():
    now = datetime.now(timezone.utc)
    r = _req(
        executable_at=now - timedelta(days=2), expires_at=now - timedelta(seconds=1)
    )
    assert r.is_expired and not r.is_ready


def test_cancelled_or_completed_is_never_ready():
    past = datetime.now(timezone.utc) - timedelta(hours=1)
    assert not _req(executable_at=past, cancelled_at=past).is_ready
    assert not _req(executable_at=past, completed_at=past).is_ready
    assert _req(cancelled_at=past).is_cancelled
    assert _req(completed_at=past).is_completed


def test_naive_datetimes_treated_as_utc():
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    r = _req(
        executable_at=now - timedelta(seconds=5), expires_at=now + timedelta(days=1)
    )
    assert r.is_ready and not r.is_expired


def test_migration_creates_table():
    m = Path("alembic/versions/20261231_0001_security_recovery_requests.py").read_text()
    assert 'revision = "20261231_0001"' in m
    assert 'down_revision = "20261230_0001"' in m
    assert '"security_recovery_requests"' in m
    assert 'ondelete="CASCADE"' in m
    assert '"ix_security_recovery_requests_user_id"' in m
    assert "unique=True" in m
    assert "def downgrade" in m and "drop_table" in m
