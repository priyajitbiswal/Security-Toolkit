"""
Password Strength Auditor module.

Analyze password strength, get scores, recommendations, time-to-crack estimates,
check against breaches (HIBP), and generate strong passwords.
"""

from .scoring import calculate_security_score, format_report
from .time_estimator import estimate_crack_time, format_time_report
from .generator import generate_password, generate_passphrase

__all__ = [
    "calculate_security_score",
    "format_report",
    "estimate_crack_time",
    "format_time_report",
    "generate_password",
    "generate_passphrase",
]
