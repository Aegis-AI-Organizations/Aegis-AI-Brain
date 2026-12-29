import base64
import json
import os
import struct
import uuid
from hashlib import sha256
from unittest.mock import MagicMock, patch

import cbor2
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from config.config import WEBAUTHN_ORIGINS, WEBAUTHN_RP_ID
from models.user import User
from models.webauthn_credential import WebauthnCredential
from services import webauthn_challenges
from services import webauthn_service
from services.webauthn_challenges import ChallengeStoreUnavailable
from services.webauthn_service import WebauthnVerificationError

ORIGIN = WEBAUTHN_ORIGINS[0]


class _FakeRedis:
    def __init__(self):
        self.data = {}

    def set(self, key, value, ex=None):
        self.data[key] = value
        return True

    def getdel(self, key):
        return self.data.pop(key, None)


@pytest.fixture(autouse=True)
def _fake_redis():
    with patch("services.totp_rate_limit._redis_client", return_value=_FakeRedis()):
        yield


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class SoftwareAuthenticator:
    """Minimal ES256 authenticator, attestation format `none`."""

    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.credential_id = os.urandom(32)
        self.counter = 0

    def _cose_key(self) -> bytes:
        nums = self.key.public_key().public_numbers()
        return cbor2.dumps(
            {
                1: 2,
                3: -7,
                -1: 1,
                -2: nums.x.to_bytes(32, "big"),
                -3: nums.y.to_bytes(32, "big"),
            }
        )

    def _auth_data(self, flags: int, attested: bool) -> bytes:
        data = sha256(WEBAUTHN_RP_ID.encode()).digest()
        data += bytes([flags]) + struct.pack(">I", self.counter)
        if attested:
            data += b"\x00" * 16
            data += struct.pack(">H", len(self.credential_id)) + self.credential_id
            data += self._cose_key()
        return data

    def register(self, challenge: bytes, origin: str = ORIGIN, uv: bool = True) -> str:
        client_data = json.dumps(
            {"type": "webauthn.create", "challenge": _b64(challenge), "origin": origin}
        ).encode()
        flags = 0x01 | 0x40 | (0x04 if uv else 0)
        att = cbor2.dumps(
            {"fmt": "none", "attStmt": {}, "authData": self._auth_data(flags, True)}
        )
        return json.dumps(
            {
                "id": _b64(self.credential_id),
                "rawId": _b64(self.credential_id),
                "type": "public-key",
                "response": {
                    "clientDataJSON": _b64(client_data),
                    "attestationObject": _b64(att),
                    "transports": ["internal", "hybrid"],
                },
                "clientExtensionResults": {},
            }
        )

    def authenticate(
        self,
        challenge: bytes,
        origin: str = ORIGIN,
        uv: bool = True,
        counter: int | None = None,
        tamper: bool = False,
    ) -> str:
        if counter is None:
            self.counter += 1
        else:
            self.counter = counter
        client_data = json.dumps(
            {"type": "webauthn.get", "challenge": _b64(challenge), "origin": origin}
        ).encode()
        auth_data = self._auth_data(0x01 | (0x04 if uv else 0), False)
        signature = self.key.sign(
            auth_data + sha256(client_data).digest(), ec.ECDSA(hashes.SHA256())
        )
        if tamper:
            signature = signature[:-1] + bytes([signature[-1] ^ 0xFF])
        return json.dumps(
            {
                "id": _b64(self.credential_id),
                "rawId": _b64(self.credential_id),
                "type": "public-key",
                "response": {
                    "clientDataJSON": _b64(client_data),
                    "authenticatorData": _b64(auth_data),
                    "signature": _b64(signature),
                },
                "clientExtensionResults": {},
            }
        )


def _stored(auth, verified, sign_count=0):
    return WebauthnCredential(
        id=uuid.uuid4(),
        user_id=uuid.uuid4(),
        credential_id=_b64(verified.credential_id),
        public_key=verified.public_key,
        sign_count=sign_count,
        name="Key",
    )


def _registered():
    auth = SoftwareAuthenticator()
    user = User(id=uuid.uuid4(), email="a@b.com")
    _opts, challenge = webauthn_service.registration_options(user, [])
    verified = webauthn_service.verify_registration(auth.register(challenge), challenge)
    return auth, verified


# ---- challenge store -------------------------------------------------------


def test_challenge_store_and_consume_once():
    cid = webauthn_challenges.store("login", {"c": "x"})
    assert isinstance(cid, str) and cid
    assert webauthn_challenges.consume(cid, "login") == {"c": "x"}
    assert webauthn_challenges.consume(cid, "login") is None


def test_challenge_wrong_purpose_is_rejected_and_burned():
    cid = webauthn_challenges.store("login", {"c": "x"})
    assert webauthn_challenges.consume(cid, "mfa") is None
    assert webauthn_challenges.consume(cid, "login") is None  # burned


def test_register_challenge_is_in_its_own_namespace():
    cid = webauthn_challenges.store("register", {"c": "x"})
    assert webauthn_challenges.consume(cid, "login") is None
    assert webauthn_challenges.consume(cid, "register") == {"c": "x"}


def test_challenge_unknown_id_returns_none():
    assert webauthn_challenges.consume("nope", "login") is None


def test_challenge_store_sets_ttl():
    fake = MagicMock()
    with patch("services.totp_rate_limit._redis_client", return_value=fake):
        webauthn_challenges.store("mfa", {}, ttl=120)
    assert fake.set.call_args.kwargs["ex"] == 120
    assert fake.set.call_args.args[0].startswith("webauthn-challenge:")


def test_challenge_redis_failure_is_fail_closed():
    broken = MagicMock()
    broken.set.side_effect = ConnectionError("down")
    broken.getdel.side_effect = ConnectionError("down")
    with patch("services.totp_rate_limit._redis_client", return_value=broken):
        with pytest.raises(ChallengeStoreUnavailable):
            webauthn_challenges.store("login", {})
        with pytest.raises(ChallengeStoreUnavailable):
            webauthn_challenges.consume("0" * 32, "login")


# ---- webauthn wrapper ------------------------------------------------------


def test_registration_options_shape():
    user = User(id=uuid.uuid4(), email="a@b.com")
    options_json, challenge = webauthn_service.registration_options(user, [])
    options = json.loads(options_json)
    assert isinstance(challenge, bytes) and challenge
    assert options["rp"]["id"] == WEBAUTHN_RP_ID
    assert options["attestation"] == "none"
    assert options["authenticatorSelection"]["userVerification"] == "required"
    assert options["authenticatorSelection"]["residentKey"] == "required"


def test_registration_excludes_existing_credentials():
    auth, verified = _registered()
    existing = _stored(auth, verified)
    user = User(id=uuid.uuid4(), email="a@b.com")
    options_json, _ = webauthn_service.registration_options(user, [existing])
    assert (
        json.loads(options_json)["excludeCredentials"][0]["id"]
        == existing.credential_id
    )


def test_registration_round_trip():
    auth, verified = _registered()
    assert verified.credential_id == auth.credential_id
    assert verified.sign_count == 0
    assert verified.transports == "internal,hybrid"
    assert verified.public_key


def test_registration_wrong_origin_fails():
    auth = SoftwareAuthenticator()
    user = User(id=uuid.uuid4(), email="a@b.com")
    _o, challenge = webauthn_service.registration_options(user, [])
    with pytest.raises(WebauthnVerificationError):
        webauthn_service.verify_registration(
            auth.register(challenge, origin="https://evil.example"), challenge
        )


def test_registration_requires_user_verification():
    auth = SoftwareAuthenticator()
    user = User(id=uuid.uuid4(), email="a@b.com")
    _o, challenge = webauthn_service.registration_options(user, [])
    with pytest.raises(WebauthnVerificationError):
        webauthn_service.verify_registration(
            auth.register(challenge, uv=False), challenge
        )


def test_registration_garbage_fails_cleanly():
    with pytest.raises(WebauthnVerificationError):
        webauthn_service.verify_registration("not json", b"x")


def test_authentication_round_trip_updates_counter():
    auth, verified = _registered()
    cred = _stored(auth, verified)
    _o, challenge = webauthn_service.authentication_options([cred], require_uv=True)
    assert (
        webauthn_service.verify_authentication(
            auth.authenticate(challenge), challenge, cred, True
        )
        == 1
    )


def test_authentication_options_unrestricted_when_no_credentials():
    options_json, _ = webauthn_service.authentication_options(None, require_uv=True)
    options = json.loads(options_json)
    assert not options.get("allowCredentials")
    assert options["userVerification"] == "required"


def test_authentication_options_limited_and_preferred():
    auth, verified = _registered()
    cred = _stored(auth, verified)
    options_json, _ = webauthn_service.authentication_options([cred], require_uv=False)
    options = json.loads(options_json)
    assert options["allowCredentials"][0]["id"] == cred.credential_id
    assert options["userVerification"] == "preferred"


def test_authentication_tampered_signature_fails():
    auth, verified = _registered()
    cred = _stored(auth, verified)
    _o, challenge = webauthn_service.authentication_options([cred], True)
    with pytest.raises(WebauthnVerificationError):
        webauthn_service.verify_authentication(
            auth.authenticate(challenge, tamper=True), challenge, cred, True
        )


def test_authentication_wrong_origin_fails():
    auth, verified = _registered()
    cred = _stored(auth, verified)
    _o, challenge = webauthn_service.authentication_options([cred], True)
    with pytest.raises(WebauthnVerificationError):
        webauthn_service.verify_authentication(
            auth.authenticate(challenge, origin="https://evil.example"),
            challenge,
            cred,
            True,
        )


def test_authentication_wrong_challenge_fails():
    auth, verified = _registered()
    cred = _stored(auth, verified)
    _o, challenge = webauthn_service.authentication_options([cred], True)
    with pytest.raises(WebauthnVerificationError):
        webauthn_service.verify_authentication(
            auth.authenticate(challenge), b"another-challenge", cred, True
        )


def test_authentication_requires_uv_when_asked():
    auth, verified = _registered()
    cred = _stored(auth, verified)
    _o, challenge = webauthn_service.authentication_options([cred], True)
    with pytest.raises(WebauthnVerificationError):
        webauthn_service.verify_authentication(
            auth.authenticate(challenge, uv=False), challenge, cred, True
        )
    # ...but is accepted when UV is only preferred
    assert webauthn_service.verify_authentication(
        auth.authenticate(challenge, uv=False), challenge, cred, False
    )


def test_authentication_regressing_sign_count_fails():
    auth, verified = _registered()
    cred = _stored(auth, verified, sign_count=10)
    _o, challenge = webauthn_service.authentication_options([cred], True)
    with pytest.raises(WebauthnVerificationError):
        webauthn_service.verify_authentication(
            auth.authenticate(challenge, counter=5), challenge, cred, True
        )


def test_authentication_zero_counters_are_accepted():
    auth, verified = _registered()
    cred = _stored(auth, verified, sign_count=0)
    _o, challenge = webauthn_service.authentication_options([cred], True)
    assert (
        webauthn_service.verify_authentication(
            auth.authenticate(challenge, counter=0), challenge, cred, True
        )
        == 0
    )
