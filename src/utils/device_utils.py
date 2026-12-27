"""Lightweight User-Agent parsing for session/device labelling."""

import re


def _detect_browser(user_agent: str) -> str | None:
    # Edge also contains "Chrome/", so it must be checked before Chrome.
    if re.search(r"Edg/", user_agent):
        return "Edge"
    if re.search(r"Chrome/", user_agent):
        return "Chrome"
    if re.search(r"Firefox/", user_agent):
        return "Firefox"
    # Chrome on iOS and Chromium-based UAs also contain "Safari/";
    # real Safari has "Version/" and no "Chrome/".
    if (
        re.search(r"Safari/", user_agent)
        and re.search(r"Version/", user_agent)
        and not re.search(r"Chrome/", user_agent)
    ):
        return "Safari"
    return None


def _detect_os(user_agent: str) -> str | None:
    if re.search(r"Windows NT", user_agent):
        return "Windows"
    if re.search(r"iPhone|iPad", user_agent):
        return "iOS"
    if re.search(r"Mac OS X", user_agent):
        return "macOS"
    if re.search(r"Android", user_agent):
        return "Android"
    if re.search(r"Linux", user_agent):
        return "Linux"
    return None


def _detect_device_name(user_agent: str) -> str | None:
    if re.search(r"iPhone", user_agent):
        return "iPhone"
    if re.search(r"iPad", user_agent):
        return "iPad"
    if re.search(r"Android", user_agent):
        return (
            "Téléphone Android"
            if re.search(r"Mobile", user_agent)
            else "Tablette Android"
        )
    if re.search(r"Macintosh", user_agent):
        return "Mac"
    if re.search(r"Windows NT", user_agent):
        return "PC Windows"
    if re.search(r"Linux", user_agent):
        return "PC Linux"
    return None


def parse_user_agent(user_agent: str | None) -> dict:
    """Extract a coarse device name, browser and OS from a User-Agent string.

    Returns ``{"device_name": ..., "browser": ..., "os": ...}``. Each field is
    ``None`` when it cannot be determined, and every field is ``None`` when
    ``user_agent`` is empty or unrecognized.
    """
    if not user_agent:
        return {"device_name": None, "browser": None, "os": None}
    return {
        "device_name": _detect_device_name(user_agent),
        "browser": _detect_browser(user_agent),
        "os": _detect_os(user_agent),
    }
