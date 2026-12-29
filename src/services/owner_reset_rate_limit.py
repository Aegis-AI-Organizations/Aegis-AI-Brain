"""Throttle on owner-password failures for ResetMemberSecurity (fail-closed)."""

import logging

from services import totp_rate_limit

logger = logging.getLogger(__name__)

LIMIT = 5
WINDOW_SECONDS = 900


class ThrottleUnavailable(Exception):
    """Redis could not be reached: the request must be refused."""


def _key(owner_id: str) -> str:
    return f"owner-reset-fail:{owner_id}"


def is_locked(owner_id: str) -> bool:
    """True once the owner has spent LIMIT failed password attempts in the window."""
    try:
        raw = totp_rate_limit._redis_client().get(_key(owner_id))
    except Exception as exc:
        logger.warning("Owner reset throttle unavailable: %s", type(exc).__name__)
        raise ThrottleUnavailable() from exc
    return raw is not None and int(raw) >= LIMIT


def register_failure(owner_id: str) -> None:
    key = _key(owner_id)
    try:
        client = totp_rate_limit._redis_client()
        # Create the key with its TTL first so a failure between the two calls
        # can never leave a counter without expiry (a permanent lockout).
        client.set(key, 0, ex=WINDOW_SECONDS, nx=True)
        client.incr(key)
    except Exception as exc:
        logger.warning("Owner reset throttle unavailable: %s", type(exc).__name__)
        raise ThrottleUnavailable() from exc


def reset(owner_id: str) -> None:
    try:
        totp_rate_limit._redis_client().delete(_key(owner_id))
    except Exception as exc:
        logger.warning("Owner reset throttle unavailable: %s", type(exc).__name__)
        raise ThrottleUnavailable() from exc
