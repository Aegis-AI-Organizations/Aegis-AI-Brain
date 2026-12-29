"""Thin wrapper around py_webauthn. Never logs challenges, credential ids or keys."""

import json
from dataclasses import dataclass

from webauthn import (
    base64url_to_bytes,
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import bytes_to_base64url
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from config.config import WEBAUTHN_ORIGINS, WEBAUTHN_RP_ID, WEBAUTHN_RP_NAME
from models.webauthn_credential import WebauthnCredential

_KNOWN_TRANSPORTS = {"usb", "nfc", "ble", "internal", "hybrid", "cable", "smart-card"}


class WebauthnVerificationError(Exception):
    """Any registration or authentication verification failure."""


@dataclass
class VerifiedRegistration:
    credential_id: bytes
    public_key: bytes
    sign_count: int
    transports: str | None


def _descriptors(credentials: list[WebauthnCredential]):
    return [
        PublicKeyCredentialDescriptor(id=base64url_to_bytes(c.credential_id))
        for c in credentials
    ]


def registration_options(user, existing: list[WebauthnCredential]) -> tuple[str, bytes]:
    options = generate_registration_options(
        rp_id=WEBAUTHN_RP_ID,
        rp_name=WEBAUTHN_RP_NAME,
        user_name=user.email,
        user_id=user.id.bytes,
        exclude_credentials=_descriptors(existing),
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
    )
    return options_to_json(options), options.challenge


def _transports_from_json(credential_json: str) -> str | None:
    try:
        raw = json.loads(credential_json)["response"].get("transports") or []
    except Exception:
        return None
    kept = list(
        dict.fromkeys(t for t in raw if isinstance(t, str) and t in _KNOWN_TRANSPORTS)
    )
    return ",".join(kept) or None


def verify_registration(credential_json: str, challenge: bytes) -> VerifiedRegistration:
    try:
        verified = verify_registration_response(
            credential=credential_json,
            expected_challenge=challenge,
            expected_rp_id=WEBAUTHN_RP_ID,
            expected_origin=WEBAUTHN_ORIGINS,
            require_user_verification=True,
        )
    except Exception as exc:
        raise WebauthnVerificationError("registration verification failed") from exc
    return VerifiedRegistration(
        credential_id=verified.credential_id,
        public_key=verified.credential_public_key,
        sign_count=verified.sign_count,
        transports=_transports_from_json(credential_json),
    )


def authentication_options(
    credentials: list[WebauthnCredential] | None, require_uv: bool
) -> tuple[str, bytes]:
    options = generate_authentication_options(
        rp_id=WEBAUTHN_RP_ID,
        allow_credentials=_descriptors(credentials) if credentials else None,
        user_verification=(
            UserVerificationRequirement.REQUIRED
            if require_uv
            else UserVerificationRequirement.PREFERRED
        ),
    )
    return options_to_json(options), options.challenge


def verify_authentication(
    credential_json: str,
    challenge: bytes,
    credential: WebauthnCredential,
    require_uv: bool,
) -> int:
    """Return the new sign_count. py_webauthn rejects a counter that does not
    increase, unless both the stored and the received counters are zero."""
    try:
        verified = verify_authentication_response(
            credential=credential_json,
            expected_challenge=challenge,
            expected_rp_id=WEBAUTHN_RP_ID,
            expected_origin=WEBAUTHN_ORIGINS,
            credential_public_key=credential.public_key,
            credential_current_sign_count=credential.sign_count,
            require_user_verification=require_uv,
        )
    except Exception as exc:
        raise WebauthnVerificationError("authentication verification failed") from exc
    return verified.new_sign_count


def credential_id_to_str(credential_id: bytes) -> str:
    return bytes_to_base64url(credential_id)
