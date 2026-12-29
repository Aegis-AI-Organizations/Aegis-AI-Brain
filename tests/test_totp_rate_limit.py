from unittest.mock import patch, MagicMock

from services.totp_rate_limit import (
    register_totp_failure,
    is_totp_locked,
    totp_attempt_key,
    TOTP_ATTEMPT_LIMIT,
    TOTP_ATTEMPT_TTL_SECONDS,
)


def test_locked_after_five_failures():
    mock_client = MagicMock()
    counts = iter(range(1, 6))
    mock_client.incr.side_effect = lambda key: next(counts)
    mock_client.get.return_value = str(TOTP_ATTEMPT_LIMIT)
    with patch("services.totp_rate_limit._redis_client", return_value=mock_client):
        for _ in range(5):
            register_totp_failure("jti-123")
        assert is_totp_locked("jti-123") is True


def test_not_locked_below_threshold():
    mock_client = MagicMock()
    counts = iter(range(1, 5))
    mock_client.incr.side_effect = lambda key: next(counts)
    mock_client.get.return_value = str(TOTP_ATTEMPT_LIMIT - 1)
    with patch("services.totp_rate_limit._redis_client", return_value=mock_client):
        for _ in range(4):
            register_totp_failure("jti-123")
        assert is_totp_locked("jti-123") is False


def test_is_totp_locked_fails_open_on_redis_error():
    mock_client = MagicMock()
    mock_client.get.side_effect = ConnectionError("redis down")
    with patch("services.totp_rate_limit._redis_client", return_value=mock_client):
        assert is_totp_locked("jti-123") is False


def test_expire_only_set_on_first_failure():
    mock_client = MagicMock()
    counts = iter([1, 2, 3])
    mock_client.incr.side_effect = lambda key: next(counts)
    with patch("services.totp_rate_limit._redis_client", return_value=mock_client):
        register_totp_failure("jti-123")
        register_totp_failure("jti-123")
        register_totp_failure("jti-123")

    key = totp_attempt_key("jti-123")
    mock_client.expire.assert_called_once_with(key, TOTP_ATTEMPT_TTL_SECONDS)
