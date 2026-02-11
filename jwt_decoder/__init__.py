"""
JWT Decoder module.

Decode and inspect JWT (JSON Web Token) structure.
Shows header, payload, and expiry - does not verify signature.
"""

from .decoder import decode_jwt, DecodeResult

__all__ = ["decode_jwt", "DecodeResult"]
