from cryptography.fernet import Fernet

from config import config


def encrypt_secret(raw: str) -> bytes:
    return Fernet(config.TOTP_ENCRYPTION_KEY.encode()).encrypt(raw.encode())


def decrypt_secret(blob: bytes) -> str:
    return Fernet(config.TOTP_ENCRYPTION_KEY.encode()).decrypt(blob).decode()
