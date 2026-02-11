"""
Similarity - Detects passwords close to common words.
"""

from typing import List, Tuple


def levenshtein_distance(s1: str, s2: str) -> int:
    """Edit distance between two strings."""
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)
    prev = list(range(len(s2) + 1))
    for i, c1 in enumerate(s1):
        curr = [i + 1]
        for j, c2 in enumerate(s2):
            insert_cost = prev[j + 1] + 1
            delete_cost = curr[j] + 1
            replace_cost = prev[j] + (0 if c1 == c2 else 1)
            curr.append(min(insert_cost, delete_cost, replace_cost))
        prev = curr
    return prev[-1]


def find_similar_words(
    password: str, dictionary: List[str], threshold: int = 2
) -> List[Tuple[str, int]]:
    """Find dictionary words within threshold edits of password."""
    password_lower = password.lower()
    similar = []
    for word in dictionary:
        word_lower = word.lower()
        if abs(len(word_lower) - len(password_lower)) > threshold:
            continue
        dist = levenshtein_distance(password_lower, word_lower)
        if 0 < dist <= threshold:
            similar.append((word, dist))
    return similar[:5]
