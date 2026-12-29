"""Per-IP throttle for the unauthenticated passkey login start (fail-closed)."""

import logging

from services import totp_rate_limit

logger = logging.getLogger(__name__)

PASSKEY_START_LIMIT = 20
PASSKEY_START_WINDOW_SECONDS = 60


class ThrottleUnavailable(Exception):
    """Redis could not be reached: the request must be refused."""


def allow_passkey_login_start(ip_address: str | None) -> bool:
    """Count one request for this IP. False once the window budget is spent.
    Raises ThrottleUnavailable when Redis fails (fail-closed)."""
    key = f"passkey-login-start:{ip_address or 'unknown'}"
    try:
        client = totp_rate_limit._redis_client()
        # Create the key with its TTL first so a failure between the two calls
        # can never leave a counter without expiry (a permanent lockout).
        client.set(key, 0, ex=PASSKEY_START_WINDOW_SECONDS, nx=True)
        count = client.incr(key)
    except Exception as exc:
        logger.warning("Passkey throttle unavailable: %s", type(exc).__name__)
        raise ThrottleUnavailable() from exc
    return int(count) <= PASSKEY_START_LIMIT
