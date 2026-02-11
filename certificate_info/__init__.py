"""
Certificate Info module.

Shows SSL/TLS certificate details for a domain.
Uses Python's built-in ssl module - no external dependencies.
"""

from .inspector import get_certificate_info

__all__ = ["get_certificate_info"]
