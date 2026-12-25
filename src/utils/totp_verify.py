import time

import pyotp

from models.user import User
from utils.totp_crypto import decrypt_secret


def verify_and_consume_totp_code(user: User, code: str) -> bool:
    """Verify a TOTP code with a ±1 step (30s) window and reject replays.

    On success, mutates `user.totp_last_used_step` in place. Never commits
    any DB session — the caller is responsible for persisting the change.
    """
    secret = decrypt_secret(user.totp_secret_encrypted)
    totp = pyotp.TOTP(secret)
    for offset in (-1, 0, 1):
        step = int(time.time() / 30) + offset
        if totp.at(step * 30) == code:
            if user.totp_last_used_step is None or step > user.totp_last_used_step:
                user.totp_last_used_step = step
                return True
    return False
