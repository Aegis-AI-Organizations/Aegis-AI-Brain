"""Single-use recovery codes for 2FA.

Codes are never stored or logged in plaintext: only an HMAC-SHA256 hex digest
(keyed with the TOTP encryption key) is persisted.
"""

import hashlib
import hmac
import secrets
from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session

from config import config
from models.recovery_code import RecoveryCode

_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
_CODE_LENGTH = 10


def generate_codes(count: int = 10) -> list[str]:
    codes: set[str] = set()
    while len(codes) < count:
        raw = "".join(secrets.choice(_ALPHABET) for _ in range(_CODE_LENGTH))
        codes.add(f"{raw[:5]}-{raw[5:]}")
    return list(codes)


def normalize_code(raw: str) -> str:
    return raw.replace("-", "").replace(" ", "").upper()


def hash_code(raw: str) -> str:
    return hmac.new(
        config.TOTP_ENCRYPTION_KEY.encode(),
        normalize_code(raw).encode(),
        hashlib.sha256,
    ).hexdigest()


def replace_codes(db: Session, user_id: UUID) -> list[str]:
    """Replace all of the user's codes with fresh ones. Caller commits."""
    db.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user_id))
    codes = generate_codes()
    db.add_all(RecoveryCode(user_id=user_id, code_hash=hash_code(c)) for c in codes)
    db.flush()
    return codes


def consume_code(db: Session, user_id: UUID, raw: str) -> bool:
    """Atomically mark a matching unused code as used. Caller commits."""
    result = db.execute(
        update(RecoveryCode)
        .where(
            RecoveryCode.user_id == user_id,
            RecoveryCode.code_hash == hash_code(raw),
            RecoveryCode.used_at.is_(None),
        )
        .values(used_at=datetime.now(timezone.utc))
    )
    return result.rowcount == 1


def remaining_count(db: Session, user_id: UUID) -> int:
    return (
        db.scalar(
            select(func.count())
            .select_from(RecoveryCode)
            .where(RecoveryCode.user_id == user_id, RecoveryCode.used_at.is_(None))
        )
        or 0
    )


def ever_generated(db: Session, user_id: UUID) -> bool:
    return (
        db.scalar(
            select(func.count())
            .select_from(RecoveryCode)
            .where(RecoveryCode.user_id == user_id)
        )
        or 0
    ) > 0
