"""Throttle on owner-password failures for ResetMemberSecurity (fail-closed)."""

import logging

from services import totp_rate_limit

logger = logging.getLogger(__name__)

LIMIT = 5
WINDOW_SECONDS = 900


class ThrottleUnavailable(Exception):
    """Redis could not be reached: the request must be refused."""


def _key(owner_id: str) -> str:
    return f"owner-reset-attempts:{owner_id}"


def acquire_attempt(owner_id: str) -> bool:
    """Atomically count one attempt; False once the window budget is spent.

    Counted BEFORE the password is checked, so parallel requests cannot all
    slip under the limit. Raises ThrottleUnavailable on Redis errors (fail-closed).
    """
    key = _key(owner_id)
    try:
        client = totp_rate_limit._redis_client()
        # Create the key with its TTL first so a failure between the two calls
        # can never leave a counter without expiry (a permanent lockout).
        client.set(key, 0, ex=WINDOW_SECONDS, nx=True)
        count = client.incr(key)
    except Exception as exc:
        logger.warning("Owner reset throttle unavailable: %s", type(exc).__name__)
        raise ThrottleUnavailable() from exc
    return int(count) <= LIMIT


def reset(owner_id: str) -> None:
    try:
        totp_rate_limit._redis_client().delete(_key(owner_id))
    except Exception as exc:
        logger.warning("Owner reset throttle unavailable: %s", type(exc).__name__)
        raise ThrottleUnavailable() from exc
