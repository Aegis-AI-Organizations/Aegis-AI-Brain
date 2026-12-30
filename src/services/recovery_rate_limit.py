"""Throttles for self-service security recovery (Redis, fail-closed, atomic).

Every ``acquire_*`` counts one attempt BEFORE the action it guards, so parallel
requests cannot all slip under the cap. The key is created with its TTL first
(set nx ex) so a failure between the two calls never leaves a counter without
expiry. Any Redis failure raises ThrottleUnavailable.
"""

import logging

from services import totp_rate_limit

logger = logging.getLogger(__name__)

HOUR_SECONDS = 3600
REQUEST_IP_LIMIT = 10
REQUEST_EMAIL_LIMIT = 3
COMPLETE_IP_LIMIT = 20
COMPLETE_TOKEN_LIMIT = 5


class ThrottleUnavailable(Exception):
    """Redis could not be reached: the request must be refused/neutralised."""


def _count(key: str, ttl: int) -> int:
    try:
        client = totp_rate_limit._redis_client()
        client.set(key, 0, ex=ttl, nx=True)
        return int(client.incr(key))
    except Exception as exc:
        logger.warning("Recovery throttle unavailable: %s", type(exc).__name__)
        raise ThrottleUnavailable() from exc


def acquire_request_ip(ip_address: str | None) -> bool:
    key = f"recovery-request-ip:{ip_address or 'unknown'}"
    return _count(key, HOUR_SECONDS) <= REQUEST_IP_LIMIT


def acquire_request_email(email_norm: str) -> bool:
    return (
        _count(f"recovery-request-email:{email_norm}", HOUR_SECONDS)
        <= REQUEST_EMAIL_LIMIT
    )


def acquire_complete_ip(ip_address: str | None) -> bool:
    key = f"recovery-complete-ip:{ip_address or 'unknown'}"
    return _count(key, HOUR_SECONDS) <= COMPLETE_IP_LIMIT


def acquire_complete_token(token_hash: str, ttl_seconds: int) -> bool:
    """Count one finalize attempt for this request; the counter lives until the
    request expires (ttl_seconds, at least 1)."""
    return (
        _count(f"recovery-complete-token:{token_hash}", max(1, int(ttl_seconds)))
        <= COMPLETE_TOKEN_LIMIT
    )


def reset_complete_token(token_hash: str) -> None:
    try:
        totp_rate_limit._redis_client().delete(f"recovery-complete-token:{token_hash}")
    except Exception as exc:
        logger.warning("Recovery throttle unavailable: %s", type(exc).__name__)
        raise ThrottleUnavailable() from exc
