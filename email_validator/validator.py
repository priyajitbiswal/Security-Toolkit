"""
Email Validator - Format validation, disposable check, typo detection.
"""

import re
from dataclasses import dataclass, field
from typing import List

from .disposable import DISPOSABLE_DOMAINS, ROLE_PREFIXES, COMMON_TYPOS

# Simplified RFC 5322-ish pattern
EMAIL_PATTERN = re.compile(
    r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$"
)
MAX_LOCAL = 64
MAX_DOMAIN = 253
MAX_TOTAL = 254


@dataclass
class ValidationResult:
    """Result of email validation."""
    valid: bool
    email: str
    issues: List[str] = field(default_factory=list)
    suggestions: List[str] = field(default_factory=list)
    is_disposable: bool = False
    is_role_address: bool = False
    typo_correction: str = ""


def validate_email(email: str) -> ValidationResult:
    """
    Validate an email address.

    Checks:
    - Format (valid structure)
    - Disposable/temporary domains (e.g. temp-mail.org)
    - Role addresses (admin@, info@)
    - Common typos (gmail.con -> gmail.com)
    """
    email = email.strip().lower()
    result = ValidationResult(valid=False, email=email)

    if not email:
        result.issues.append("Email is empty")
        return result

    if len(email) > MAX_TOTAL:
        result.issues.append(f"Email too long (max {MAX_TOTAL})")
        return result

    if "@" not in email:
        result.issues.append("Missing @ symbol")
        return result

    parts = email.split("@")
    if len(parts) != 2:
        result.issues.append("Invalid format")
        return result

    local, domain = parts

    if len(local) > MAX_LOCAL:
        result.issues.append(f"Local part too long")
    if len(domain) > MAX_DOMAIN:
        result.issues.append(f"Domain too long")

    if not EMAIL_PATTERN.match(email):
        result.issues.append("Invalid email format")

    # Check for typo in domain
    domain_lower = domain.lower()
    if domain_lower in COMMON_TYPOS:
        result.typo_correction = f"{local}@{COMMON_TYPOS[domain_lower]}"
        result.suggestions.append(f"Did you mean {result.typo_correction}?")

    # Format valid if no critical issues so far
    format_ok = len(result.issues) == 0

    # Disposable check (warning, not format invalid)
    for disp in DISPOSABLE_DOMAINS:
        if domain_lower == disp or domain_lower.endswith("." + disp):
            result.is_disposable = True
            result.issues.append("Disposable/temporary email domain")
            result.suggestions.append("Use a permanent email for important accounts")
            break

    # Role address check (warning)
    local_lower = local.lower()
    for role in ROLE_PREFIXES:
        if local_lower == role or local_lower.startswith(role + "."):
            result.is_role_address = True
            result.issues.append("Role-based address (admin, info, etc.)")
            result.suggestions.append("Consider using a personal address for signups")
            break

    result.valid = format_ok
    return result


def format_validation_report(result: ValidationResult) -> str:
    """Format validation result as readable report."""
    lines = [
        "=" * 50,
        "EMAIL VALIDATION REPORT",
        "=" * 50,
        "",
        f"Email: {result.email}",
        f"Valid: {'Yes' if result.valid else 'No'}",
        "",
    ]
    if result.issues:
        lines.append("Issues:")
        for issue in result.issues:
            lines.append(f"  - {issue}")
        lines.append("")
    if result.suggestions:
        lines.append("Suggestions:")
        for s in result.suggestions:
            lines.append(f"  - {s}")
        lines.append("")
    if result.typo_correction:
        lines.append(f"Possible typo correction: {result.typo_correction}")
        lines.append("")
    lines.append("=" * 50)
    return "\n".join(lines)
