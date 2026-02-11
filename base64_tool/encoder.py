"""
Base64 Encoder/Decoder - Encode or decode Base64 strings.

Base64 is commonly used in configs, URLs, and to obfuscate data.
This tool helps you encode or decode without external tools.
"""

import base64
from typing import Optional, Tuple


def encode_base64(text: str, encoding: str = "utf-8") -> Tuple[str, Optional[str]]:
    """
    Encode text to Base64.

    Returns (encoded_string, error_message).
    error_message is None on success.
    """
    try:
        data = text.encode(encoding)
        encoded = base64.b64encode(data).decode("ascii")
        return encoded, None
    except Exception as e:
        return "", str(e)


def decode_base64(encoded: str, encoding: str = "utf-8") -> Tuple[str, Optional[str]]:
    """
    Decode Base64 to text.

    Returns (decoded_string, error_message).
    error_message is None on success.
    """
    try:
        # Base64 can have newlines/whitespace - strip them
        encoded = encoded.strip().replace("\n", "").replace("\r", "")
        data = base64.b64decode(encoded)
        decoded = data.decode(encoding)
        return decoded, None
    except Exception as e:
        return "", str(e)


def is_valid_base64(s: str) -> bool:
    """Check if string looks like valid Base64."""
    s = s.strip().replace("\n", "").replace("\r", "")
    if len(s) % 4 != 0:
        return False
    try:
        base64.b64decode(s)
        return True
    except Exception:
        return False


def format_base64_report(mode: str, input_str: str, output_str: str, error: Optional[str]) -> str:
    """Format result as readable report."""
    lines = [
        "=" * 50,
        "BASE64 " + ("ENCODE" if mode == "encode" else "DECODE"),
        "=" * 50,
        "",
    ]
    if error:
        lines.append(f"Error: {error}")
    else:
        lines.append(f"Input:  {_truncate(input_str, 80)}")
        lines.append(f"Output: {_truncate(output_str, 80)}")
    lines.extend(["", "=" * 50])
    return "\n".join(lines)


def _truncate(s: str, max_len: int) -> str:
    """Truncate string with ellipsis if too long."""
    if len(s) <= max_len:
        return s
    return s[: max_len - 3] + "..."
