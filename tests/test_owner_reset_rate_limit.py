from unittest.mock import patch

import pytest

from services import owner_reset_rate_limit as rl


class _FakeRedis:
    def __init__(self):
        self.data = {}
        self.ttl = {}

    def set(self, key, value, ex=None, nx=False):
        if nx and key in self.data:
            return None
        self.data[key] = value
        self.ttl[key] = ex
        return True

    def incr(self, key):
        self.data[key] = int(self.data.get(key, 0)) + 1
        return self.data[key]

    def get(self, key):
        v = self.data.get(key)
        return None if v is None else str(v)

    def delete(self, key):
        self.data.pop(key, None)
        self.ttl.pop(key, None)


@pytest.fixture
def fake():
    f = _FakeRedis()
    with patch("services.totp_rate_limit._redis_client", return_value=f):
        yield f


def test_five_failures_then_locked(fake):
    for _ in range(rl.LIMIT):
        assert rl.is_locked("o1") is False
        rl.register_failure("o1")
    assert rl.is_locked("o1") is True
    assert rl.is_locked("o2") is False


def test_reset_clears(fake):
    for _ in range(rl.LIMIT):
        rl.register_failure("o1")
    rl.reset("o1")
    assert rl.is_locked("o1") is False


def test_key_has_ttl(fake):
    rl.register_failure("o1")
    assert list(fake.ttl.values()) == [rl.WINDOW_SECONDS]
    assert rl.WINDOW_SECONDS == 900


def test_redis_error_raises_unavailable():
    with patch("services.totp_rate_limit._redis_client", side_effect=OSError("down")):
        with pytest.raises(rl.ThrottleUnavailable):
            rl.is_locked("o1")
        with pytest.raises(rl.ThrottleUnavailable):
            rl.register_failure("o1")
        with pytest.raises(rl.ThrottleUnavailable):
            rl.reset("o1")
