import json

import redis

from config.config import REDIS_HOST, REDIS_PASSWORD, REDIS_PORT

REGISTRY_CREDENTIAL_TTL_SECONDS = 900


def registry_credential_key(scan_id: str) -> str:
    return f"scan-registry-cred:{scan_id}"


def _redis_client():
    return redis.Redis(
        host=REDIS_HOST,
        port=int(REDIS_PORT),
        decode_responses=True,
        **({"password": REDIS_PASSWORD} if REDIS_PASSWORD else {}),
    )


def store_registry_credential(
    scan_id: str, host: str, username: str, password: str
) -> None:
    _redis_client().setex(
        registry_credential_key(scan_id),
        REGISTRY_CREDENTIAL_TTL_SECONDS,
        json.dumps({"host": host, "username": username, "password": password}),
    )


def redeem_registry_credential(ref: str) -> dict | None:
    raw = _redis_client().get(registry_credential_key(ref))
    return json.loads(raw) if raw else None
