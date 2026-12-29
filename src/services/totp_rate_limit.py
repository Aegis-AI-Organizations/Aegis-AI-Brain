import logging

import redis

from config.config import REDIS_HOST, REDIS_PASSWORD, REDIS_PORT

logger = logging.getLogger(__name__)

TOTP_ATTEMPT_LIMIT = 5
TOTP_ATTEMPT_TTL_SECONDS = 900
REDIS_SOCKET_TIMEOUT_SECONDS = 0.2

_client: redis.Redis | None = None


def totp_attempt_key(jti: str) -> str:
    return f"totp-attempts:{jti}"


def _redis_client():
    """Shared client (one connection pool), created lazily on first use."""
    global _client
    if _client is None:
        _client = redis.Redis(
            host=REDIS_HOST,
            port=int(REDIS_PORT),
            decode_responses=True,
            socket_timeout=REDIS_SOCKET_TIMEOUT_SECONDS,
            socket_connect_timeout=REDIS_SOCKET_TIMEOUT_SECONDS,
            **({"password": REDIS_PASSWORD} if REDIS_PASSWORD else {}),
        )
    return _client


def register_totp_failure(jti: str) -> None:
    key = totp_attempt_key(jti)
    client = _redis_client()
    count = client.incr(key)
    # Only set the TTL on the first failure in a window: setting it on every
    # failure would let an attacker extend the window indefinitely by failing slowly.
    if count == 1:
        client.expire(key, TOTP_ATTEMPT_TTL_SECONDS)


def is_totp_locked(jti: str) -> bool:
    # Fail open: a Redis outage must not block every TOTP verification attempt.
    try:
        count = _redis_client().get(totp_attempt_key(jti))
        return int(count or 0) >= TOTP_ATTEMPT_LIMIT
    except Exception as exc:
        logger.warning("TOTP rate limit check failed open: %s", exc)
        return False
