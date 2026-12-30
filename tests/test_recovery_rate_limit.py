from unittest.mock import patch

import pytest

from services import recovery_rate_limit as rl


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


def test_request_ip_cap_10_per_hour(fake):
    assert [rl.acquire_request_ip("1.1.1.1") for _ in range(10)] == [True] * 10
    assert rl.acquire_request_ip("1.1.1.1") is False
    assert rl.acquire_request_ip("2.2.2.2") is True
    assert set(fake.ttl.values()) == {3600}


def test_request_email_cap_3_per_hour(fake):
    assert [rl.acquire_request_email("a@b.c") for _ in range(3)] == [True] * 3
    assert rl.acquire_request_email("a@b.c") is False
    assert rl.acquire_request_email("x@b.c") is True
    assert set(fake.ttl.values()) == {3600}


def test_complete_ip_cap_20_per_hour(fake):
    assert [rl.acquire_complete_ip("1.1.1.1") for _ in range(20)] == [True] * 20
    assert rl.acquire_complete_ip("1.1.1.1") is False


def test_complete_token_cap_5_with_given_ttl(fake):
    assert [rl.acquire_complete_token("h", 1234) for _ in range(5)] == [True] * 5
    assert rl.acquire_complete_token("h", 1234) is False
    assert list(fake.ttl.values()) == [1234]
    assert rl.acquire_complete_token("other", 10) is True


def test_complete_token_ttl_never_below_one(fake):
    rl.acquire_complete_token("h", 0)
    assert list(fake.ttl.values()) == [1]


def test_reset_complete_token(fake):
    for _ in range(6):
        rl.acquire_complete_token("h", 100)
    rl.reset_complete_token("h")
    assert rl.acquire_complete_token("h", 100) is True


def test_unknown_ip_does_not_crash(fake):
    assert rl.acquire_request_ip(None) is True


@pytest.mark.parametrize(
    "call",
    [
        lambda: rl.acquire_request_ip("i"),
        lambda: rl.acquire_request_email("e"),
        lambda: rl.acquire_complete_ip("i"),
        lambda: rl.acquire_complete_token("h", 10),
        lambda: rl.reset_complete_token("h"),
    ],
)
def test_redis_error_raises_throttle_unavailable(call):
    with patch(
        "services.totp_rate_limit._redis_client", side_effect=RuntimeError("down")
    ):
        with pytest.raises(rl.ThrottleUnavailable):
            call()
