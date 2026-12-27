from utils.device_utils import parse_user_agent


def test_parse_user_agent_chrome_mac():
    ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    result = parse_user_agent(ua)
    assert result == {"device_name": "Mac", "browser": "Chrome", "os": "macOS"}


def test_parse_user_agent_safari_iphone():
    ua = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1"
    result = parse_user_agent(ua)
    assert result == {"device_name": "iPhone", "browser": "Safari", "os": "iOS"}


def test_parse_user_agent_firefox_windows():
    ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0"
    result = parse_user_agent(ua)
    assert result == {
        "device_name": "PC Windows",
        "browser": "Firefox",
        "os": "Windows",
    }


def test_parse_user_agent_empty_returns_all_none():
    assert parse_user_agent(None) == {"device_name": None, "browser": None, "os": None}
    assert parse_user_agent("") == {"device_name": None, "browser": None, "os": None}


def test_parse_user_agent_unrecognized_returns_all_none():
    assert parse_user_agent("curl/8.0.1") == {
        "device_name": None,
        "browser": None,
        "os": None,
    }
