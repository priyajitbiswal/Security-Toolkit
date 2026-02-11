"""
Base64 encoder/decoder module.

Encode text to Base64 or decode Base64 back to text.
Useful for configs, debugging, and understanding obfuscated data.
"""

from .encoder import encode_base64, decode_base64

__all__ = ["encode_base64", "decode_base64"]
