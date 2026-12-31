import pytest

from config import config
from config.config import validate_webauthn_config


def test_https_same_host_and_subdomain_pass():
    validate_webauthn_config(
        "aegis-ai.fr", ["https://aegis-ai.fr", "https://app.aegis-ai.fr"]
    )


def test_http_origin_rejected():
    with pytest.raises(RuntimeError, match="https"):
        validate_webauthn_config("aegis-ai.fr", ["http://aegis-ai.fr"])


def test_host_mismatch_rejected():
    with pytest.raises(RuntimeError, match="WEBAUTHN_RP_ID"):
        validate_webauthn_config("aegis-ai.fr", ["https://evil.com"])


def test_lookalike_suffix_rejected():
    with pytest.raises(RuntimeError):
        validate_webauthn_config("aegis-ai.fr", ["https://notaegis-ai.fr"])


def test_dev_defaults_untouched_in_test_environment():
    # Under pytest the dev branch is used: localhost defaults are kept and the
    # production validation is not applied.
    assert config.WEBAUTHN_RP_ID
    assert config._is_lower_env() is True
    if config.WEBAUTHN_RP_ID == "localhost":
        assert "http://localhost" in config.WEBAUTHN_ORIGINS
