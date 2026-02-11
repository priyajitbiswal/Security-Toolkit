"""
Time Estimator - How long would it take to crack this password?
"""

from typing import Dict

from .analyzer import analyze_password


def estimate_crack_time(
    password: str, attempts_per_second: int = 1_000_000
) -> Dict:
    """Estimate time to crack using brute force."""
    if not password:
        return {
            "instant": True,
            "time_formatted": "Instant",
            "scenarios": {},
            "total_combinations": 0,
        }

    analysis = analyze_password(password)
    charset_size = 0
    if analysis["has_lowercase"]:
        charset_size += 26
    if analysis["has_uppercase"]:
        charset_size += 26
    if analysis["has_digits"]:
        charset_size += 10
    if analysis["has_special"]:
        charset_size += 32
    if charset_size == 0:
        charset_size = 1

    total = sum(charset_size ** n for n in range(1, len(password) + 1))
    avg_attempts = total / 2
    seconds = avg_attempts / attempts_per_second

    scenarios = {
        "Home PC (1,000/sec)": _format_time(seconds * 1000),
        "Powerful PC (100,000/sec)": _format_time(seconds * 10),
        "GPU cluster (1,000,000/sec)": _format_time(seconds),
        "Botnet (10,000,000/sec)": _format_time(seconds / 10),
    }

    return {
        "instant": seconds < 1,
        "time_formatted": _format_time(seconds),
        "time_seconds": seconds,
        "total_combinations": total,
        "charset_size": charset_size,
        "scenarios": scenarios,
    }


def _format_time(seconds: float) -> str:
    if seconds < 1:
        return "Less than a second"
    if seconds < 60:
        return f"{seconds:.1f} seconds"
    if seconds < 3600:
        return f"{seconds/60:.1f} minutes"
    if seconds < 86400:
        return f"{seconds/3600:.1f} hours"
    if seconds < 31536000:
        return f"{seconds/86400:.1f} days"
    return f"{seconds/31536000:.1f} years"


def format_time_report(result: Dict) -> str:
    """Format time estimate into readable report."""
    lines = [
        "=" * 50,
        "TIME TO CRACK (brute force estimate)",
        "=" * 50,
        "",
    ]
    if result["instant"]:
        lines.append("WARNING: This password could be cracked almost instantly!")
    else:
        lines.append(f"Average case: {result['time_formatted']}")
        lines.extend(["", "By attacker type:"])
        for name, time_str in result["scenarios"].items():
            lines.append(f"  - {name}: {time_str}")
    lines.extend(
        ["", f"Possible combinations: {result.get('total_combinations', 0):,}", "=" * 50]
    )
    return "\n".join(lines)
