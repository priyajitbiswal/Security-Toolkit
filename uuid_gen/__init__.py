"""
UUID Generator module.

Generates UUIDs (v4) for IDs, tokens, and unique identifiers.
Uses Python's built-in uuid module - no external dependencies.
"""

from .generator import generate_uuid, generate_uuids

__all__ = ["generate_uuid", "generate_uuids"]
