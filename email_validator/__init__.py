"""
Email Validator & Disposable Checker module.

Validate email format, check for disposable domains, detect typos.
"""

from .validator import validate_email, ValidationResult

__all__ = ["validate_email", "ValidationResult"]
