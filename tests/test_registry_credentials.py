from unittest.mock import MagicMock, patch

from services.registry_credentials import (
    redeem_registry_credential,
    registry_credential_key,
    store_registry_credential,
)


def test_store_registry_credential_sets_with_ttl():
    redis_client = MagicMock()
    with patch(
        "services.registry_credentials._redis_client", return_value=redis_client
    ):
        store_registry_credential("scan-123", "registry.example.com", "bot", "hunter2")
    redis_client.setex.assert_called_once_with(
        registry_credential_key("scan-123"),
        900,
        '{"host": "registry.example.com", "username": "bot", "password": "hunter2"}',
    )


def test_redeem_registry_credential_returns_stored_value():
    redis_client = MagicMock()
    redis_client.get.return_value = (
        '{"host": "registry.example.com", "username": "bot", "password": "hunter2"}'
    )
    with patch(
        "services.registry_credentials._redis_client", return_value=redis_client
    ):
        result = redeem_registry_credential("scan-123")
    assert result == {
        "host": "registry.example.com",
        "username": "bot",
        "password": "hunter2",
    }


def test_redeem_registry_credential_returns_none_when_missing_or_expired():
    redis_client = MagicMock()
    redis_client.get.return_value = None
    with patch(
        "services.registry_credentials._redis_client", return_value=redis_client
    ):
        assert redeem_registry_credential("scan-123") is None
