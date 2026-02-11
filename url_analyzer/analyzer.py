"""
URL Analyzer - Parse URLs, detect phishing indicators.
"""

import re
from dataclasses import dataclass, field
from typing import List, Optional
from urllib.parse import urlparse

try:
    import idna
    HAS_IDNA = True
except ImportError:
    HAS_IDNA = False

# Suspicious keywords often in phishing URLs
PHISHING_KEYWORDS = [
    "login", "signin", "verify", "account", "secure", "update", "confirm",
    "banking", "paypal", "amazon", "apple", "microsoft", "password",
    "suspended", "locked", "urgent", "action-required", "click-here",
]

# Known safe TLDs (simplified)
SUSPICIOUS_TLDS = [".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".work"]

# Typosquatting patterns (common brand + common typo)
TYPOSQUAT_PATTERNS = [
    (r"goog[1l]e", "google"),
    (r"paypa[1l]", "paypal"),
    (r"amaz[o0]n", "amazon"),
    (r"faceb[o0]ok", "facebook"),
    (r"micros[o0]ft", "microsoft"),
    (r"app[1l]e", "apple"),
    (r"netf[1l]ix", "netflix"),
]


@dataclass
class AnalysisResult:
    """Result of URL analysis."""
    url: str
    parsed: Optional[dict] = None
    safe: bool = True
    issues: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    final_url: str = ""
    uses_https: bool = False
    domain: str = ""


def analyze_url(url: str, follow_redirects: bool = False) -> AnalysisResult:
    """
    Analyze a URL for phishing and safety indicators.

    Checks: HTTPS, typosquatting (goog1e.com), suspicious TLDs,
    phishing keywords in path, subdomain tricks.
    Set follow_redirects=True to see where the URL ultimately goes.
    """
    url = url.strip()
    result = AnalysisResult(url=url)

    if not url:
        result.safe = False
        result.issues.append("Empty URL")
        return result

    if not url.startswith(("http://", "https://")):
        url = "https://" + url
        result.warnings.append("Added https:// - URL had no scheme")

    try:
        parsed = urlparse(url)
        result.parsed = {
            "scheme": parsed.scheme,
            "netloc": parsed.netloc,
            "path": parsed.path,
            "query": parsed.query,
        }
        result.uses_https = parsed.scheme == "https"
        result.domain = parsed.netloc.lower() if parsed.netloc else ""
        result.final_url = url

        # Decode punycode if available
        if HAS_IDNA and parsed.netloc:
            try:
                result.domain = idna.decode(parsed.netloc)
            except Exception:
                pass

        # Check HTTPS
        if not result.uses_https:
            result.warnings.append("URL uses HTTP (not secure)")

        # Check for suspicious TLDs
        for tld in SUSPICIOUS_TLDS:
            if result.domain.endswith(tld):
                result.warnings.append(f"Suspicious TLD: {tld}")

        # Check path/query for phishing keywords
        full_path = (parsed.path + "?" + parsed.query).lower()
        for kw in PHISHING_KEYWORDS:
            if kw in full_path:
                result.warnings.append(f"Contains '{kw}' - common in phishing URLs")
                break

        # Typosquatting check (only flag if domain contains typo, not the real brand)
        domain_lower = result.domain.lower()
        for pattern, brand in TYPOSQUAT_PATTERNS:
            match = re.search(pattern, domain_lower)
            if match and match.group(0) != brand:
                result.issues.append(f"Possible typosquatting of {brand}")
                result.safe = False
                break

        # Subdomain trick (e.g. paypal.evil.com)
        if "." in result.domain:
            parts = result.domain.split(".")
            if len(parts) >= 3:
                subdomain = parts[0].lower()
                for brand in ["paypal", "amazon", "google", "apple", "microsoft"]:
                    if brand in subdomain and brand not in ".".join(parts[1:]):
                        result.issues.append(f"Suspicious: '{brand}' in subdomain of different domain")
                        result.safe = False
                        break

        # Follow redirects if requested
        if follow_redirects:
            try:
                import requests
                resp = requests.get(url, timeout=5, allow_redirects=True)
                result.final_url = resp.url
                if resp.url != url:
                    result.warnings.append(f"Redirects to: {resp.url}")
            except Exception:
                pass

        if result.issues:
            result.safe = False

    except Exception as e:
        result.safe = False
        result.issues.append(f"Failed to parse URL: {e}")

    return result


def format_analysis_report(result: AnalysisResult) -> str:
    """Format analysis result as readable report."""
    lines = [
        "=" * 50,
        "URL ANALYSIS REPORT",
        "=" * 50,
        "",
        f"URL: {result.url}",
        f"Safe: {'Yes' if result.safe else 'No'}",
        f"HTTPS: {'Yes' if result.uses_https else 'No'}",
        f"Domain: {result.domain}",
        "",
    ]
    if result.issues:
        lines.append("Issues:")
        for issue in result.issues:
            lines.append(f"  - {issue}")
        lines.append("")
    if result.warnings:
        lines.append("Warnings:")
        for w in result.warnings:
            lines.append(f"  - {w}")
        lines.append("")
    if result.final_url and result.final_url != result.url:
        lines.append(f"Final URL (after redirects): {result.final_url}")
        lines.append("")
    lines.append("=" * 50)
    return "\n".join(lines)
