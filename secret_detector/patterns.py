"""Pattern definitions for secret detection."""

import re
from typing import List, Tuple

# (pattern_name, regex_pattern, description)
# Patterns look for common secret formats - high precision to reduce false positives
SECRET_PATTERNS: List[Tuple[str, str, str]] = [
    # API Keys
    ("aws_key", r"AKIA[0-9A-Z]{16}", "AWS Access Key ID"),
    ("aws_secret", r"(?i)aws_secret_access_key\s*=\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?", "AWS Secret Key"),
    ("github_token", r"ghp_[A-Za-z0-9]{36}", "GitHub Personal Access Token"),
    ("github_oauth", r"gho_[A-Za-z0-9]{36}", "GitHub OAuth Token"),
    ("slack_token", r"xox[baprs]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*", "Slack Token"),
    ("stripe_key", r"sk_live_[0-9a-zA-Z]{24,}", "Stripe Secret Key"),
    ("stripe_pk", r"pk_live_[0-9a-zA-Z]{24,}", "Stripe Publishable Key"),
    ("generic_api_key", r"(?i)(api[_-]?key|apikey)\s*[:=]\s*['\"]?([a-zA-Z0-9_\-]{20,})['\"]?", "Generic API Key"),
    # Tokens
    ("bearer_token", r"(?i)bearer\s+([a-zA-Z0-9_\-\.]{20,})", "Bearer Token"),
    ("jwt", r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", "JWT Token"),
    ("private_key", r"-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----", "Private Key"),
    # Passwords in configs (exclude variable refs like args.x, input())
    ("password_in_config", r"(?i)(password|passwd|pwd)\s*[:=]\s*['\"]([^'\"]{8,})['\"]", "Password in config"),
    ("secret_in_config", r"(?i)(secret)\s*[:=]\s*['\"]([^'\"]{8,})['\"]", "Secret in config"),
]
