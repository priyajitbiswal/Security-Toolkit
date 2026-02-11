"""
Strength Analyzer - Examines what makes a password weak or strong.

This module looks at:
- Length: longer passwords are harder to guess
- Character types: mix of letters, numbers, symbols
- Weak patterns: sequences (abc, 123), keyboard patterns (qwerty), repeated chars
"""

import math
import string
from typing import Dict, List, Tuple


def analyze_password(password: str) -> Dict:
    """Analyze a password and return its characteristics."""
    if not password:
        return {
            "length": 0,
            "has_lowercase": False,
            "has_uppercase": False,
            "has_digits": False,
            "has_special": False,
            "character_variety": 0,
            "common_patterns": [],
            "entropy": 0.0,
            "unique_chars": 0,
        }

    analysis = {
        "length": len(password),
        "has_lowercase": any(c.islower() for c in password),
        "has_uppercase": any(c.isupper() for c in password),
        "has_digits": any(c.isdigit() for c in password),
        "has_special": any(c in string.punctuation for c in password),
        "character_variety": _count_character_types(password),
        "common_patterns": _detect_weak_patterns(password),
        "entropy": _calculate_entropy(password),
        "unique_chars": len(set(password)),
    }
    return analysis


def _count_character_types(password: str) -> int:
    """Count how many character types are used: lowercase, uppercase, digits, symbols."""
    count = 0
    if any(c.islower() for c in password):
        count += 1
    if any(c.isupper() for c in password):
        count += 1
    if any(c.isdigit() for c in password):
        count += 1
    if any(c in string.punctuation for c in password):
        count += 1
    return count


def _detect_weak_patterns(password: str) -> List[str]:
    """Find patterns that make passwords easy to guess (e.g. abc, 123, qwerty)."""
    patterns = []
    if _has_sequential_chars(password):
        patterns.append("sequential_chars")
    if _has_repeated_chars(password):
        patterns.append("repeated_chars")
    if _has_keyboard_pattern(password):
        patterns.append("keyboard_pattern")
    if password.islower() or password.isupper():
        patterns.append("single_case")
    if password.isdigit():
        patterns.append("only_digits")
    if password.isalpha():
        patterns.append("only_letters")
    weak_starts = ["password", "admin", "user", "test", "123"]
    if any(password.lower().startswith(s) for s in weak_starts):
        patterns.append("common_prefix")
    return patterns


def _has_sequential_chars(password: str) -> bool:
    sequences = [
        "abcdefghijklmnopqrstuvwxyz",
        "0123456789",
        "qwertyuiop",
        "asdfghjkl",
        "zxcvbnm",
    ]
    pwd_lower = password.lower()
    for seq in sequences:
        for i in range(len(seq) - 2):
            if seq[i : i + 3] in pwd_lower:
                return True
    return False


def _has_repeated_chars(password: str) -> bool:
    for i in range(len(password) - 2):
        if password[i] == password[i + 1] == password[i + 2]:
            return True
    return False


def _has_keyboard_pattern(password: str) -> bool:
    rows = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"]
    pwd_lower = password.lower()
    for row in rows:
        for i in range(len(row) - 2):
            if row[i : i + 3] in pwd_lower:
                return True
    return False


def _calculate_entropy(password: str) -> float:
    """Calculate entropy (randomness). Higher = harder to guess."""
    if not password:
        return 0.0
    charset_size = 0
    if any(c.islower() for c in password):
        charset_size += 26
    if any(c.isupper() for c in password):
        charset_size += 26
    if any(c.isdigit() for c in password):
        charset_size += 10
    if any(c in string.punctuation for c in password):
        charset_size += 32
    if charset_size == 0:
        return 0.0
    entropy = len(password) * math.log2(charset_size)
    return round(entropy, 1)


def check_dictionary_match(password: str, dictionary: List[str]) -> Tuple[bool, int]:
    """Check if password is in the common passwords list. Returns (found, position)."""
    pwd_lower = password.lower()
    for i, word in enumerate(dictionary):
        if word.lower() == pwd_lower:
            return True, i
    return False, -1
