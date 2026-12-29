from utils.totp_crypto import decrypt_secret, encrypt_secret


def test_encrypt_then_decrypt_round_trips():
    blob = encrypt_secret("JBSWY3DPEHPK3PXP")
    assert decrypt_secret(blob) == "JBSWY3DPEHPK3PXP"


def test_encrypted_blob_does_not_contain_plaintext_secret():
    blob = encrypt_secret("JBSWY3DPEHPK3PXP")
    assert b"JBSWY3DPEHPK3PXP" not in blob
