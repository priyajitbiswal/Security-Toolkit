"""
Username Availability Checker - Check if username exists on platforms.

Uses public APIs (no auth). Rate limits may apply.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False


# Platform name -> (url_template, method, check_func)
# check_func: (resp) -> bool where True = available (not taken)
def _github_check(resp):
    return resp.status_code == 404


def _reddit_check(resp):
    return resp.status_code == 404


def _gitlab_check(resp):
    if resp.status_code != 200:
        return False
    try:
        data = resp.json()
        return isinstance(data, list) and len(data) == 0
    except Exception:
        return False


PLATFORMS = [
    ("GitHub", "https://api.github.com/users/{}", "GET", _github_check),
    ("Reddit", "https://www.reddit.com/user/{}/about.json", "GET", _reddit_check),
    ("GitLab", "https://gitlab.com/api/v4/users?username={}", "GET", _gitlab_check),
]


@dataclass
class PlatformResult:
    """Result for one platform."""
    platform: str
    available: bool  # True = username available (not taken)
    error: Optional[str] = None


@dataclass
class CheckResult:
    """Result of username check."""
    username: str
    success: bool
    error: Optional[str] = None
    results: List[PlatformResult] = field(default_factory=list)


def _check_platform(
    platform: str, url: str, method: str, check_func, username: str, timeout: float
) -> PlatformResult:
    """Check single platform. Returns PlatformResult with available=True if not taken."""
    try:
        resp = requests.request(method, url.format(username), timeout=timeout)
        available = check_func(resp)
        return PlatformResult(platform=platform, available=available)
    except requests.RequestException as e:
        return PlatformResult(platform=platform, available=False, error=str(e))


def check_username(username: str, timeout: float = 5.0) -> CheckResult:
    """
    Check if username exists on common platforms.

    available=True means the username is NOT taken (you could use it).
    available=False means it's taken or check failed.

    Args:
        username: Username to check.
        timeout: Request timeout per platform.

    Returns:
        CheckResult with per-platform availability.
    """
    username = username.strip()
    if not username:
        return CheckResult(username="", success=False, error="Empty username")

    # Basic validation - alphanumeric, underscore, hyphen
    if not all(c.isalnum() or c in "_-" for c in username):
        return CheckResult(username=username, success=False, error="Invalid username format")

    if not HAS_REQUESTS:
        return CheckResult(
            username=username,
            success=False,
            error="requests not installed. Run: pip install requests",
        )

    results = []
    for platform, url_tpl, method, check_func in PLATFORMS:
        r = _check_platform(platform, url_tpl, method, check_func, username, timeout)
        results.append(r)

    return CheckResult(username=username, success=True, results=results)


def format_username_report(result: CheckResult) -> str:
    """Format check result as readable report."""
    lines = [
        "=" * 50,
        "USERNAME AVAILABILITY",
        "=" * 50,
        "",
        f"Username: {result.username}",
        "",
    ]
    if not result.success:
        lines.append(f"Error: {result.error}")
        lines.extend(["", "=" * 50])
        return "\n".join(lines)

    lines.append("Platform results (Available = not taken):")
    lines.append("")
    for r in result.results:
        status = "Available" if r.available else "Taken"
        if r.error:
            status += f" ({r.error})"
        lines.append(f"  {r.platform}: {status}")
    lines.extend(["", "=" * 50])
    return "\n".join(lines)
