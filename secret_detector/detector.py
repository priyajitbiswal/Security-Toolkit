"""
Secret Detector - Finds exposed API keys, tokens, and passwords in text or files.

Uses regex patterns to detect common secret formats.
Designed to reduce false positives - may miss some custom formats.
"""

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Tuple, Union

from .patterns import SECRET_PATTERNS


@dataclass
class DetectionResult:
    """Result of secret detection scan."""
    found: bool
    secrets: List[dict] = field(default_factory=list)
    total_count: int = 0


def scan_text(text: str) -> DetectionResult:
    """
    Scan text for exposed secrets.

    Returns DetectionResult with list of found secrets (type, snippet, line).
    """
    result = DetectionResult(found=False)
    lines = text.split("\n")

    for pattern_name, pattern, description in SECRET_PATTERNS:
        try:
            regex = re.compile(pattern)
            for line_num, line in enumerate(lines, 1):
                matches = regex.finditer(line)
                for match in matches:
                    # Prefer captured group (the actual secret) over full match
                    if match.groups():
                        snippet = next((g for g in match.groups() if g), match.group(0))
                    else:
                        snippet = match.group(0)

                    # Mask for display - show first/last few chars only
                    masked = _mask_secret(snippet)

                    result.secrets.append({
                        "type": pattern_name,
                        "description": description,
                        "snippet": masked,
                        "line": line_num,
                    })
                    result.total_count += 1
        except re.error:
            continue

    result.found = result.total_count > 0
    return result


def scan_file(filepath: Union[str, Path]) -> Tuple[DetectionResult, Optional[str]]:
    """
    Scan a file for exposed secrets.

    Returns (DetectionResult, error_message).
    error_message is None on success.
    """
    path = Path(filepath)
    if not path.exists():
        return DetectionResult(found=False), "File not found"
    if not path.is_file():
        return DetectionResult(found=False), "Path is not a file"

    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            text = f.read()
        return scan_text(text), None
    except (IOError, OSError) as e:
        return DetectionResult(found=False), str(e)


def _mask_secret(s: str, show_chars: int = 4) -> str:
    """Mask secret for safe display. Shows first and last few chars."""
    if len(s) <= show_chars * 2:
        return "*" * len(s)
    return s[:show_chars] + "..." + s[-show_chars:]


def format_detection_report(result: DetectionResult, source: str = "text") -> str:
    """Format detection result as readable report."""
    lines = [
        "=" * 50,
        "SECRET DETECTION REPORT",
        "=" * 50,
        "",
        f"Source: {source}",
        f"Secrets found: {result.total_count}",
        "",
    ]
    if result.found:
        lines.append("WARNING: Potential secrets detected!")
        lines.append("")
        for i, s in enumerate(result.secrets[:20], 1):  # Limit to 20
            lines.append(f"  {i}. [{s['description']}] Line {s['line']}")
            lines.append(f"     Snippet: {s['snippet']}")
            lines.append("")
        if result.total_count > 20:
            lines.append(f"  ... and {result.total_count - 20} more")
            lines.append("")
        lines.append("Action: Remove these from your code/config and rotate any exposed keys.")
    else:
        lines.append("No obvious secrets detected.")
    lines.extend(["", "=" * 50])
    return "\n".join(lines)
