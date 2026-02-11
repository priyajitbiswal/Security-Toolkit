"""
Scoring - Turns analysis into score and recommendations.
"""

from typing import Dict, List

from .analyzer import analyze_password, check_dictionary_match
from .similarity import find_similar_words


def calculate_security_score(password: str, dictionary: List[str] = None) -> Dict:
    """Calculate security score (0-100) and recommendations."""
    if dictionary is None:
        dictionary = []

    analysis = analyze_password(password)
    score = 0.0

    if analysis["length"] >= 12:
        score += 30
    elif analysis["length"] >= 8:
        score += 20
    elif analysis["length"] >= 6:
        score += 10
    else:
        score += analysis["length"] * 2

    score += analysis["character_variety"] * 6.25
    score += min(analysis["entropy"] / 4, 25)
    score -= len(analysis["common_patterns"]) * 5

    if dictionary:
        is_common, _ = check_dictionary_match(password, dictionary)
        if is_common:
            score -= 30

    score = max(0, min(100, score))
    level = _get_level(score)
    recommendations = _get_recommendations(password, analysis, dictionary)

    return {
        "score": round(score, 1),
        "level": level,
        "recommendations": recommendations,
        "analysis": analysis,
    }


def _get_level(score: float) -> str:
    if score >= 80:
        return "Very Strong"
    if score >= 60:
        return "Strong"
    if score >= 40:
        return "Moderate"
    if score >= 20:
        return "Weak"
    return "Very Weak"


def _get_recommendations(
    password: str, analysis: Dict, dictionary: List[str]
) -> List[str]:
    recs = []
    if analysis["length"] < 8:
        recs.append(f"Use at least 8 characters (you have {analysis['length']})")
    elif analysis["length"] < 12:
        recs.append("Use 12+ characters for better security")

    if not analysis["has_lowercase"]:
        recs.append("Add lowercase letters (a-z)")
    if not analysis["has_uppercase"]:
        recs.append("Add uppercase letters (A-Z)")
    if not analysis["has_digits"]:
        recs.append("Add numbers (0-9)")
    if not analysis["has_special"]:
        recs.append("Add symbols (!@#$%^&*)")

    if "sequential_chars" in analysis["common_patterns"]:
        recs.append("Avoid sequences like abc, 123")
    if "repeated_chars" in analysis["common_patterns"]:
        recs.append("Avoid repeated characters like aaa, 111")
    if "keyboard_pattern" in analysis["common_patterns"]:
        recs.append("Avoid keyboard patterns like qwerty")
    if "common_prefix" in analysis["common_patterns"]:
        recs.append("Avoid common starts like password, admin")

    if dictionary:
        is_common, _ = check_dictionary_match(password, dictionary)
        if is_common:
            recs.insert(0, "This is a very common password - choose something unique!")
        similar = find_similar_words(password, dictionary, threshold=2)
        if similar:
            words = ", ".join(w for w, _ in similar[:3])
            recs.append(f"Your password is similar to: {words}")

    if not recs:
        recs.append("Good job! Your password meets strong security practices.")
    return recs


def format_report(result: Dict) -> str:
    """Format results into readable report."""
    lines = [
        "=" * 50,
        "PASSWORD STRENGTH REPORT",
        "=" * 50,
        "",
        f"Score: {result['score']}/100  |  Level: {result['level']}",
        "",
        "What we found:",
        f"  - Length: {result['analysis']['length']} characters",
        f"  - Character types: {result['analysis']['character_variety']}/4",
        f"  - Lowercase: {'Yes' if result['analysis']['has_lowercase'] else 'No'}",
        f"  - Uppercase: {'Yes' if result['analysis']['has_uppercase'] else 'No'}",
        f"  - Digits: {'Yes' if result['analysis']['has_digits'] else 'No'}",
        f"  - Symbols: {'Yes' if result['analysis']['has_special'] else 'No'}",
    ]
    if result["analysis"]["common_patterns"]:
        lines.append(
            f"  - Weak patterns: {', '.join(result['analysis']['common_patterns'])}"
        )
    lines.extend(["", "Recommendations:"])
    for i, rec in enumerate(result["recommendations"], 1):
        lines.append(f"  {i}. {rec}")
    lines.extend(["", "=" * 50])
    return "\n".join(lines)
