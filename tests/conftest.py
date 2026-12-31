import pytest
import os
import sys

# Ensure src is in path for imports
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../src")))

# Set dummy JWT_SECRET and POSTGRES_PASSWORD for test collection/execution if not already set.
# This prevents collection errors after hardening config.py and db.py.
if not os.getenv("JWT_SECRET"):
    os.environ["JWT_SECRET"] = "ci-test-secret-should-not-be-used-in-prod"
if not os.getenv("TOTP_ENCRYPTION_KEY"):
    os.environ["TOTP_ENCRYPTION_KEY"] = "lF8BS1CIEsXITw13JvAXp5nOG5sCAKlggK_Mq7emo7g="
if not os.getenv("WEBAUTHN_RP_ID"):
    os.environ["WEBAUTHN_RP_ID"] = "localhost"
if not os.getenv("WEBAUTHN_ORIGINS"):
    os.environ["WEBAUTHN_ORIGINS"] = "http://localhost:3000,http://localhost"
if not os.getenv("POSTGRES_PASSWORD"):
    os.environ["POSTGRES_PASSWORD"] = "dummy-password-for-tests"


@pytest.fixture(scope="session")
def anyio_backend():
    return "asyncio"


@pytest.fixture(autouse=True)
def reset_broadcaster():
    """Reset the global broadcaster between tests.

    pytest-asyncio (strict mode) creates a new event loop per test. The
    broadcaster singleton caches its loop reference, so without this reset
    it would hold a reference to the *previous* test's closed loop and
    silently drop broadcasts (RuntimeError: Event loop is closed).
    """
    from grpc_services.broadcaster import broadcaster

    broadcaster.loop = None
    broadcaster.queues = set()
    yield
    broadcaster.loop = None
    broadcaster.queues = set()


@pytest.fixture(autouse=True)
def no_real_smtp(monkeypatch):
    """AuthService() would otherwise build a Mailpit client and try real SMTP
    for security-alert emails sent by tests that use the default service."""
    from unittest.mock import MagicMock

    monkeypatch.setattr(
        "grpc_services.auth.create_email_service", lambda *a, **k: MagicMock()
    )
