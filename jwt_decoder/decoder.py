"""
JWT Decoder - Decode and inspect JWT tokens.

Shows header, payload, and expiry. Does NOT verify the signature -
use this only to inspect tokens you already have, not to validate untrusted input.
"""

import base64
import json
from dataclasses import dataclass, field
from typing import Any, Dict, Optional

# Base64url uses - and _ instead of + and /
# JWT pads with = but we need to add padding for Python's b64decode


def _b64_decode(s: str) -> bytes:
    """Decode base64url string."""
    s = s.replace("-", "+").replace("_", "/")
    padding = 4 - len(s) % 4
    if padding != 4:
        s += "=" * padding
    return base64.b64decode(s)


@dataclass
class DecodeResult:
    """Result of JWT decode."""
    valid: bool
    header: Optional[Dict[str, Any]] = None
    payload: Optional[Dict[str, Any]] = None
    error: Optional[str] = None
    expired: bool = False
    expires_at: Optional[float] = None


def decode_jwt(token: str) -> DecodeResult:
    """
    Decode a JWT token without verifying the signature.

    Returns header, payload, and expiry info.
    Use only for inspecting tokens - does not validate authenticity.
    """
    token = token.strip()
    if not token:
        return DecodeResult(valid=False, error="Empty token")

    parts = token.split(".")
    if len(parts) != 3:
        return DecodeResult(valid=False, error="Invalid JWT format (expected 3 parts)")

    try:
        header_b64, payload_b64, _ = parts
        header_json = _b64_decode(header_b64).decode("utf-8")
        payload_json = _b64_decode(payload_b64).decode("utf-8")

        header = json.loads(header_json)
        payload = json.loads(payload_json)

        # Check expiry (exp claim is seconds since epoch)
        import time
        expired = False
        exp = payload.get("exp")
        if exp is not None:
            expired = time.time() > exp

        return DecodeResult(
            valid=True,
            header=header,
            payload=payload,
            expired=expired,
            expires_at=float(exp) if exp is not None else None,
        )
    except json.JSONDecodeError as e:
        return DecodeResult(valid=False, error=f"Invalid JSON: {e}")
    except Exception as e:
        return DecodeResult(valid=False, error=str(e))


def format_jwt_report(result: DecodeResult) -> str:
    """Format decode result as readable report."""
    lines = [
        "=" * 50,
        "JWT DECODER",
        "=" * 50,
        "",
    ]
    if not result.valid:
        lines.append(f"Error: {result.error}")
        lines.extend(["", "=" * 50])
        return "\n".join(lines)

    lines.append("Header:")
    lines.append(json.dumps(result.header, indent=2))
    lines.append("")
    lines.append("Payload:")
    lines.append(json.dumps(result.payload, indent=2))
    lines.append("")

    if result.expires_at:
        from datetime import datetime
        exp_dt = datetime.fromtimestamp(result.expires_at)
        lines.append(f"Expires: {exp_dt.isoformat()}")
        if result.expired:
            lines.append("Status: EXPIRED")
        else:
            lines.append("Status: Valid (not expired)")
    else:
        lines.append("Expiry: No exp claim")

    lines.extend(["", "=" * 50])
    return "\n".join(lines)
