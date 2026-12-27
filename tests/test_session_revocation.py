from unittest.mock import patch, MagicMock
from services.session_revocation import (
    mark_session_revoked,
    is_session_revoked,
    SESSION_REVOCATION_TTL_SECONDS,
    revoked_session_key,
)


def test_mark_session_revoked_sets_with_ttl():
    mock_client = MagicMock()
    with patch("services.session_revocation._redis_client", return_value=mock_client):
        mark_session_revoked("abc-123")
    mock_client.setex.assert_called_once_with(
        revoked_session_key("abc-123"), SESSION_REVOCATION_TTL_SECONDS, "1"
    )


def test_is_session_revoked_true():
    mock_client = MagicMock()
    mock_client.exists.return_value = 1
    with patch("services.session_revocation._redis_client", return_value=mock_client):
        assert is_session_revoked("abc-123") is True


def test_is_session_revoked_false():
    mock_client = MagicMock()
    mock_client.exists.return_value = 0
    with patch("services.session_revocation._redis_client", return_value=mock_client):
        assert is_session_revoked("abc-123") is False


def test_is_session_revoked_fails_open_on_redis_error():
    mock_client = MagicMock()
    mock_client.exists.side_effect = ConnectionError("redis down")
    with patch("services.session_revocation._redis_client", return_value=mock_client):
        assert is_session_revoked("abc-123") is False


def test_redis_client_is_shared_lazy_and_has_short_timeouts():
    import services.session_revocation as sr

    with patch.object(sr, "_client", None), patch.object(sr.redis, "Redis") as ctor:
        first = sr._redis_client()
        second = sr._redis_client()
    assert first is second
    ctor.assert_called_once()
    kwargs = ctor.call_args.kwargs
    assert kwargs["socket_timeout"] == sr.REDIS_SOCKET_TIMEOUT_SECONDS
    assert kwargs["socket_connect_timeout"] == sr.REDIS_SOCKET_TIMEOUT_SECONDS
    assert sr.REDIS_SOCKET_TIMEOUT_SECONDS <= 0.5


def test_is_session_revoked_fails_open_on_redis_timeout():
    import redis

    mock_client = MagicMock()
    mock_client.exists.side_effect = redis.exceptions.TimeoutError("hung")
    with patch("services.session_revocation._redis_client", return_value=mock_client):
        assert is_session_revoked("abc-123") is False
