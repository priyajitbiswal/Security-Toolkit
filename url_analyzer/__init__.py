"""
URL/Phishing Link Analyzer module.

Parse URLs, detect phishing indicators, check redirects.
"""

from .analyzer import analyze_url, AnalysisResult

__all__ = ["analyze_url", "AnalysisResult"]
