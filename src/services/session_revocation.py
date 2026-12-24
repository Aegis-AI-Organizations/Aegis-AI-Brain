import logging

import redis

from config.config import REDIS_HOST, REDIS_PASSWORD, REDIS_PORT

logger = logging.getLogger(__name__)

SESSION_REVOCATION_TTL_SECONDS = 900
# This check sits on every authenticated call: a hung Redis must fail fast
# (and then open) instead of blocking worker threads.
REDIS_SOCKET_TIMEOUT_SECONDS = 0.2

_client: redis.Redis | None = None


def revoked_session_key(session_id: str) -> str:
    return f"revoked-session:{session_id}"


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


def mark_session_revoked(session_id: str) -> None:
    _redis_client().setex(
        revoked_session_key(session_id), SESSION_REVOCATION_TTL_SECONDS, "1"
    )


def is_session_revoked(session_id: str) -> bool:
    # Fail open: a Redis outage must not reject every authenticated call.
    # The user.is_active and membership checks remain the primary gate.
    try:
        return bool(_redis_client().exists(revoked_session_key(session_id)))
    except Exception as exc:
        logger.warning("Session revocation check failed open: %s", exc)
        return False
