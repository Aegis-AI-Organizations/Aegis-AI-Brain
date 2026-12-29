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

    def delete(self, key):
        self.data.pop(key, None)
        self.ttl.pop(key, None)


@pytest.fixture
def fake():
    f = _FakeRedis()
    with patch("services.totp_rate_limit._redis_client", return_value=f):
        yield f


def test_five_attempts_allowed_then_refused(fake):
    assert [rl.acquire_attempt("o1") for _ in range(rl.LIMIT)] == [True] * rl.LIMIT
    assert rl.acquire_attempt("o1") is False
    assert rl.acquire_attempt("o1") is False
    assert rl.acquire_attempt("o2") is True


def test_reset_clears(fake):
    for _ in range(rl.LIMIT + 1):
        rl.acquire_attempt("o1")
    rl.reset("o1")
    assert rl.acquire_attempt("o1") is True


def test_key_has_ttl(fake):
    rl.acquire_attempt("o1")
    assert list(fake.ttl.values()) == [rl.WINDOW_SECONDS]
    assert rl.WINDOW_SECONDS == 900


def test_redis_error_raises_unavailable():
    with patch("services.totp_rate_limit._redis_client", side_effect=OSError("down")):
        with pytest.raises(rl.ThrottleUnavailable):
            rl.acquire_attempt("o1")
        with pytest.raises(rl.ThrottleUnavailable):
            rl.reset("o1")


def test_concurrent_attempts_never_exceed_limit(fake):
    from concurrent.futures import ThreadPoolExecutor

    with ThreadPoolExecutor(max_workers=16) as pool:
        results = list(pool.map(lambda _: rl.acquire_attempt("o1"), range(40)))
    assert results.count(True) == rl.LIMIT
