"""
Backup Codes - Generate and validate one-time backup codes.
"""

import random
import string
from typing import List


def generate_backup_codes(count: int = 10, length: int = 8) -> List[str]:
    """
    Generate backup codes. Format: XXXX-XXXX (alphanumeric, no ambiguous chars).
    """
    chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # No 0,O,1,I,L
    codes = set()
    while len(codes) < count:
        parts = []
        for _ in range(2):
            parts.append("".join(random.choice(chars) for _ in range(length // 2)))
        code = "-".join(parts)
        codes.add(code)
    return list(codes)


def validate_backup_code_format(code: str) -> bool:
    """Check if code matches expected format (XXXX-XXXX)."""
    code = code.strip().upper()
    if "-" not in code:
        return False
    parts = code.split("-")
    if len(parts) != 2:
        return False
    valid_chars = set("ABCDEFGHJKLMNPQRSTUVWXYZ23456789")
    for part in parts:
        if len(part) != 4:
            return False
        if not all(c in valid_chars for c in part):
            return False
    return True


def format_backup_codes_report(codes: List[str]) -> str:
    """Format backup codes as readable report."""
    lines = [
        "=" * 50,
        "2FA BACKUP CODES",
        "=" * 50,
        "",
        "Save these codes in a secure place. Each can be used once.",
        "",
    ]
    for i, code in enumerate(codes, 1):
        lines.append(f"  {i:2d}. {code}")
    lines.extend(["", "=" * 50])
    return "\n".join(lines)
