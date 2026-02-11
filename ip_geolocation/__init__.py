"""
IP Geolocation module.

Look up IP address location (country, city, ISP).
Uses free API - no key required. Requires: pip install requests
"""

from .lookup import lookup_ip

__all__ = ["lookup_ip"]
