"""
Generator - Creates strong passwords and passphrases.
"""

import random
import string


def generate_password(length: int = 16) -> str:
    """Generate a strong random password. Avoids 0, O, 1, l, I."""
    chars = string.ascii_letters + string.digits + "!@#$%^&*"
    for bad in ("0", "O", "1", "l", "I"):
        chars = chars.replace(bad, "")

    safe_lower = "abcdefghjkmnpqrstuvwxyz"
    safe_upper = "ABCDEFGHJKMNPQRSTUVWXYZ"
    safe_digits = "23456789"

    password = [
        random.choice(safe_lower),
        random.choice(safe_upper),
        random.choice(safe_digits),
        random.choice("!@#$%^&*"),
    ]
    while len(password) < length:
        password.append(random.choice(chars))
    random.shuffle(password)
    return "".join(password[:length])


def generate_passphrase(word_count: int = 4) -> str:
    """Generate a memorable passphrase from random words."""
    words = [
        "apple", "banana", "cherry", "dragon", "eagle", "forest",
        "garden", "hammer", "island", "jungle", "knight", "lemon",
        "mountain", "ocean", "planet", "queen", "river", "sunset",
        "tiger", "valley", "water", "yellow", "alpha", "bravo",
    ]
    chosen = random.sample(words, min(word_count, len(words)))
    return "-".join(w.capitalize() for w in chosen)
