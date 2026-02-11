"""
WHOIS Lookup module.

Shows domain registration info: age, registrar, expiry.
Requires: pip install python-whois
"""

from .lookup import lookup_domain

__all__ = ["lookup_domain"]
