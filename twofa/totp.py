"""
TOTP - Time-based One-Time Password generation.
"""

import base64
import hashlib
import hmac
import struct
import time
from typing import Optional

try:
    import pyotp
    HAS_PYOTP = True
except ImportError:
    HAS_PYOTP = False


def generate_totp(secret: str, digits: int = 6, interval: int = 30) -> str:
    """
    Generate current TOTP code from base32 secret.
    Requires: pip install pyotp
    """
    if not HAS_PYOTP:
        return _fallback_totp(secret, digits, interval)
    try:
        totp = pyotp.TOTP(secret, digits=digits, interval=interval)
        return totp.now()
    except Exception:
        return _fallback_totp(secret, digits, interval)


def _fallback_totp(secret: str, digits: int = 6, interval: int = 30) -> str:
    """Fallback TOTP without pyotp (RFC 6238). Returns 'Error' if secret is invalid."""
    try:
        secret = secret.replace(" ", "").upper()
        key = base64.b32decode(secret + "=" * (8 - len(secret) % 8))
        counter = int(time.time()) // interval
        counter_bytes = struct.pack(">Q", counter)
        h = hmac.new(key, counter_bytes, hashlib.sha1).digest()
        offset = h[-1] & 0x0F
        code = struct.unpack(">I", h[offset : offset + 4])[0] & 0x7FFFFFFF
        return str(code % (10 ** digits)).zfill(digits)
    except Exception:
        return "Error"  # Invalid secret - never return a fake code like 000000


def get_current_code(secret: str) -> str:
    """Get current 6-digit TOTP code."""
    return generate_totp(secret, 6, 30)


def get_otpauth_uri(secret: str, name: str = "Account", issuer: str = "SecurityToolkit") -> str:
    """Generate otpauth URI for QR code."""
    secret_clean = secret.replace(" ", "").upper()
    return f"otpauth://totp/{issuer}:{name}?secret={secret_clean}&issuer={issuer}"
