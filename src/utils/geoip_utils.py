import os
import logging
import geoip2.database
import geoip2.errors
from config.config import GEOIP_DB_PATH

logger = logging.getLogger(__name__)

_EMPTY = {"country": None, "city": None}
_reader = None


def lookup_geoip(ip_address: str | None) -> dict:
    """Approximate country/city for an IP from a local GeoLite2 City database.

    Never raises: returns {"country": None, "city": None} when GEOIP_DB_PATH is
    unset, the IP is missing, the database file is absent, or the lookup fails.
    """
    global _reader

    if not GEOIP_DB_PATH or not ip_address:
        return dict(_EMPTY)
    if not os.path.isfile(GEOIP_DB_PATH):
        logger.warning("GeoIP database not found at %s", GEOIP_DB_PATH)
        return dict(_EMPTY)

    try:
        if _reader is None:
            _reader = geoip2.database.Reader(GEOIP_DB_PATH)
        response = _reader.city(ip_address)
        return {"country": response.country.name, "city": response.city.name}
    except geoip2.errors.AddressNotFoundError:
        return dict(_EMPTY)
    except Exception as exc:
        logger.warning("GeoIP lookup failed for %s: %s", ip_address, exc)
        return dict(_EMPTY)
