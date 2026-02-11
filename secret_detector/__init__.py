"""
Secret/API Key Detector module.

Scans text or files for exposed secrets like API keys, tokens, and passwords.
Helps prevent accidental leaks in code or configs.
"""

from .detector import scan_text, scan_file, DetectionResult

__all__ = ["scan_text", "scan_file", "DetectionResult"]
