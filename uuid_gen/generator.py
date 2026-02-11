"""
UUID Generator - Generate UUID v4 identifiers.

Useful for unique IDs, tokens, and nonces.
"""

import uuid
from typing import List


def generate_uuid() -> str:
    """
    Generate a single UUID v4 (random).

    Returns a standard 36-character UUID string.
    """
    return str(uuid.uuid4())


def generate_uuids(count: int = 5) -> List[str]:
    """
    Generate multiple UUIDs.

    Args:
        count: Number of UUIDs to generate (default 5, max 100).

    Returns:
        List of UUID strings.
    """
    count = max(1, min(count, 100))
    return [str(uuid.uuid4()) for _ in range(count)]


def format_uuid_report(uuids: List[str], count: int) -> str:
    """Format UUID list as readable report."""
    lines = [
        "=" * 50,
        "UUID GENERATOR",
        "=" * 50,
        "",
        f"Generated {count} UUID(s):",
        "",
    ]
    for i, u in enumerate(uuids, 1):
        lines.append(f"  {i}. {u}")
    lines.extend(["", "=" * 50])
    return "\n".join(lines)
