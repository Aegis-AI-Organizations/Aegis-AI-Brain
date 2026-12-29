import time

import pyotp

from models.user import User
from utils.totp_crypto import encrypt_secret
from utils.totp_verify import verify_and_consume_totp_code


def make_user_with_totp_secret(secret: str) -> User:
    return User(totp_secret_encrypted=encrypt_secret(secret))


def test_valid_code_accepted_and_step_recorded():
    user = make_user_with_totp_secret("JBSWY3DPEHPK3PXP")
    code = pyotp.TOTP("JBSWY3DPEHPK3PXP").now()
    assert verify_and_consume_totp_code(user, code) is True
    assert user.totp_last_used_step is not None


def test_same_code_rejected_on_replay():
    user = make_user_with_totp_secret("JBSWY3DPEHPK3PXP")
    code = pyotp.TOTP("JBSWY3DPEHPK3PXP").now()
    assert verify_and_consume_totp_code(user, code) is True
    assert verify_and_consume_totp_code(user, code) is False


def test_wrong_code_rejected():
    user = make_user_with_totp_secret("JBSWY3DPEHPK3PXP")
    assert verify_and_consume_totp_code(user, "000000") is False


def test_previous_step_code_accepted_within_window():
    secret = "JBSWY3DPEHPK3PXP"
    user = make_user_with_totp_secret(secret)
    current_step = int(time.time() / 30)
    code = pyotp.TOTP(secret).at((current_step - 1) * 30)
    assert verify_and_consume_totp_code(user, code) is True


def test_next_step_code_accepted_within_window():
    secret = "JBSWY3DPEHPK3PXP"
    user = make_user_with_totp_secret(secret)
    current_step = int(time.time() / 30)
    code = pyotp.TOTP(secret).at((current_step + 1) * 30)
    assert verify_and_consume_totp_code(user, code) is True


def test_two_steps_away_code_rejected_outside_window():
    secret = "JBSWY3DPEHPK3PXP"
    user = make_user_with_totp_secret(secret)
    current_step = int(time.time() / 30)
    code = pyotp.TOTP(secret).at((current_step - 2) * 30)
    assert verify_and_consume_totp_code(user, code) is False


def test_malformed_empty_code_rejected_without_raising():
    user = make_user_with_totp_secret("JBSWY3DPEHPK3PXP")
    assert verify_and_consume_totp_code(user, "") is False
