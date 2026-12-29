"""Single-use WebAuthn challenges stored in Redis (fail-closed)."""

import json
import logging
import uuid

from services import totp_rate_limit

logger = logging.getLogger(__name__)

CHALLENGE_TTL_SECONDS = 120
PURPOSES = frozenset({"register", "login", "mfa"})


class ChallengeStoreUnavailable(Exception):
    """Redis could not be reached: the passkey operation must be refused."""


def _key(challenge_id: str) -> str:
    return f"webauthn-challenge:{challenge_id}"


def store(
    purpose: str,
    data: dict,
    ttl: int = CHALLENGE_TTL_SECONDS,
    challenge_id: str | None = None,
) -> str:
    """Store a challenge. `challenge_id` lets a caller bind it to a known key
    (for example one pending registration per user); default is random."""
    if purpose not in PURPOSES:
        raise ValueError("unknown challenge purpose")
    challenge_id = challenge_id or uuid.uuid4().hex
    try:
        totp_rate_limit._redis_client().set(
            _key(challenge_id), json.dumps({"purpose": purpose, "data": data}), ex=ttl
        )
    except Exception as exc:
        logger.warning("WebAuthn challenge store unavailable: %s", type(exc).__name__)
        raise ChallengeStoreUnavailable() from exc
    return challenge_id


def consume_any(
    challenge_id: str, purposes: frozenset[str] | set[str]
) -> tuple[str, dict] | None:
    """Atomically read and delete a challenge whose purpose is one of `purposes`.
    Returns (purpose, data), or None when missing, expired or of another purpose
    (the latter is burned too)."""
    try:
        raw = totp_rate_limit._redis_client().getdel(_key(challenge_id))
    except Exception as exc:
        logger.warning("WebAuthn challenge store unavailable: %s", type(exc).__name__)
        raise ChallengeStoreUnavailable() from exc
    if raw is None:
        return None
    try:
        payload = json.loads(raw)
    except (TypeError, ValueError):
        return None
    if not isinstance(payload, dict) or payload.get("purpose") not in purposes:
        return None
    data = payload.get("data")
    if not isinstance(data, dict):
        return None
    return payload["purpose"], data


def consume(challenge_id: str, purpose: str) -> dict | None:
    """Atomically read and delete a challenge. A challenge of another purpose is
    burned too, so it can never be retried against the right endpoint."""
    result = consume_any(challenge_id, {purpose})
    return result[1] if result else None
