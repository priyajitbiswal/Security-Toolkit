"""
Random String Generator - Generate random strings with configurable options.

Supports different character sets: alphanumeric, hex, url-safe, custom.
"""

import secrets
import string
from typing import Optional


# Character set presets
CHARSET_ALPHANUMERIC = string.ascii_letters + string.digits
CHARSET_HEX = string.hexdigits.upper()
CHARSET_URL_SAFE = string.ascii_letters + string.digits + "-_"
CHARSET_ALPHANUM_LOWER = string.ascii_lowercase + string.digits

# Avoid ambiguous chars (0, O, 1, l, I) for readability
CHARSET_READABLE = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789"


def generate_random_string(
    length: int = 32,
    charset: str = "alphanumeric",
    custom_charset: Optional[str] = None,
) -> str:
    """
    Generate a cryptographically secure random string.

    Args:
        length: Length of the string (default 32, max 1024).
        charset: Preset - alphanumeric, hex, url-safe, readable.
        custom_charset: Override with custom character set.

    Returns:
        Random string.
    """
    length = max(1, min(length, 1024))

    if custom_charset:
        chars = custom_charset
    elif charset == "hex":
        chars = CHARSET_HEX
    elif charset == "url-safe":
        chars = CHARSET_URL_SAFE
    elif charset == "readable":
        chars = CHARSET_READABLE
    else:
        chars = CHARSET_ALPHANUMERIC

    if not chars:
        chars = CHARSET_ALPHANUMERIC

    return "".join(secrets.choice(chars) for _ in range(length))


def format_random_report(result: str, length: int, charset: str) -> str:
    """Format random string result as readable report."""
    display = result[:60] + "..." if len(result) > 60 else result
    lines = [
        "=" * 50,
        "RANDOM STRING GENERATOR",
        "=" * 50,
        "",
        f"Length: {length}",
        f"Charset: {charset}",
        "",
        f"Result: {display}",
        "",
        "=" * 50,
    ]
    return "\n".join(lines)
