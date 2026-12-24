import logging

import redis

from config.config import REDIS_HOST, REDIS_PASSWORD, REDIS_PORT

logger = logging.getLogger(__name__)

SESSION_REVOCATION_TTL_SECONDS = 900


def revoked_session_key(session_id: str) -> str:
    return f"revoked-session:{session_id}"


def _redis_client():
    return redis.Redis(
        host=REDIS_HOST,
        port=int(REDIS_PORT),
        decode_responses=True,
        **({"password": REDIS_PASSWORD} if REDIS_PASSWORD else {}),
    )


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
