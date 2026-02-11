"""
HIBP Checker - Is this password in a known data breach?
Uses k-anonymity: only first 5 chars of hash sent to API.
"""

import hashlib
from typing import Tuple

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

HIBP_API = "https://api.pwnedpasswords.com/range/"


def check_hibp(password: str) -> Tuple[bool, int]:
    """Check if password appears in known breaches. Returns (breached, count)."""
    if not HAS_REQUESTS:
        return False, 0

    full_hash = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = full_hash[:5], full_hash[5:]

    try:
        response = requests.get(HIBP_API + prefix, timeout=10)
        response.raise_for_status()
        for line in response.text.splitlines():
            parts = line.split(":")
            if len(parts) == 2 and parts[0].strip() == suffix:
                return True, int(parts[1])
        return False, 0
    except Exception:
        return False, 0
