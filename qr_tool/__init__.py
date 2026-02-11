"""
QR Code tool - Generate and decode QR codes.

Generate: Create QR code from text/URL (saves to file).
Decode: Extract data from QR image, optionally validate URLs inside.
Requires: qrcode (generate), pyzbar + Pillow (decode)
"""

from .qr_handler import generate_qr, decode_qr

__all__ = ["generate_qr", "decode_qr"]
