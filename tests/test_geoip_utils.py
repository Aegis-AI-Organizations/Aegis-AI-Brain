from unittest.mock import patch, MagicMock

import pytest

import utils.geoip_utils as geoip_utils
from utils.geoip_utils import lookup_geoip


# Added deviation (ruled on by controller): the module caches the Reader at
# module level, so without a reset the success test's mock reader leaks into
# later tests. Reset the cache before each test.
@pytest.fixture(autouse=True)
def _reset_geoip_reader():
    geoip_utils._reader = None
    yield


def test_lookup_geoip_no_path_configured_returns_none(monkeypatch):
    monkeypatch.setattr("utils.geoip_utils.GEOIP_DB_PATH", None)
    assert lookup_geoip("8.8.8.8") == {"country": None, "city": None}


def test_lookup_geoip_missing_ip_returns_none(monkeypatch):
    monkeypatch.setattr("utils.geoip_utils.GEOIP_DB_PATH", "/tmp/GeoLite2-City.mmdb")
    assert lookup_geoip(None) == {"country": None, "city": None}


def test_lookup_geoip_file_missing_degrades_gracefully(monkeypatch):
    monkeypatch.setattr(
        "utils.geoip_utils.GEOIP_DB_PATH", "/nonexistent/GeoLite2-City.mmdb"
    )
    assert lookup_geoip("8.8.8.8") == {"country": None, "city": None}


def test_lookup_geoip_success(monkeypatch):
    monkeypatch.setattr("utils.geoip_utils.GEOIP_DB_PATH", "/tmp/GeoLite2-City.mmdb")
    mock_response = MagicMock()
    mock_response.country.name = "France"
    mock_response.city.name = "Paris"
    mock_reader = MagicMock()
    mock_reader.city.return_value = mock_response
    with patch("utils.geoip_utils.geoip2.database.Reader", return_value=mock_reader):
        with patch("os.path.isfile", return_value=True):
            assert lookup_geoip("8.8.8.8") == {"country": "France", "city": "Paris"}


def test_lookup_geoip_address_not_found_degrades_gracefully(monkeypatch):
    import geoip2.errors

    monkeypatch.setattr("utils.geoip_utils.GEOIP_DB_PATH", "/tmp/GeoLite2-City.mmdb")
    mock_reader = MagicMock()
    mock_reader.city.side_effect = geoip2.errors.AddressNotFoundError("not found")
    with patch("utils.geoip_utils.geoip2.database.Reader", return_value=mock_reader):
        with patch("os.path.isfile", return_value=True):
            assert lookup_geoip("127.0.0.1") == {"country": None, "city": None}
