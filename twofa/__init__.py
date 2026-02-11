"""
2FA Backup Code Generator module.

Generate TOTP codes, backup codes, QR codes.
"""

from .totp import generate_totp, get_current_code
from .backup_codes import generate_backup_codes, validate_backup_code_format

__all__ = [
    "generate_totp",
    "get_current_code",
    "generate_backup_codes",
    "validate_backup_code_format",
]
