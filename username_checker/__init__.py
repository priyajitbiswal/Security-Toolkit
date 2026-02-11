"""
Username Availability Checker module.

Check if a username exists on common platforms (GitHub, Reddit, etc.).
Helps avoid impersonation or brand conflicts.
Requires: pip install requests
"""

from .checker import check_username

__all__ = ["check_username"]
