"""Cryptographically secure password generation helpers."""

from __future__ import annotations

import secrets
import string


SYMBOLS = "!@#$%^&*()-_=+[]{}:,.?~"


def generate_password(
    length: int = 24,
    *,
    lowercase: bool = True,
    uppercase: bool = True,
    digits: bool = True,
    symbols: bool = True,
) -> str:
    """Generate a password and guarantee one character from every chosen class."""
    if not isinstance(length, int) or isinstance(length, bool) or not 12 <= length <= 128:
        raise ValueError("Password length must be between 12 and 128 characters")
    classes = []
    if lowercase:
        classes.append(string.ascii_lowercase)
    if uppercase:
        classes.append(string.ascii_uppercase)
    if digits:
        classes.append(string.digits)
    if symbols:
        classes.append(SYMBOLS)
    if not classes:
        raise ValueError("Select at least one character class")
    if length < len(classes):
        raise ValueError("Password length is too short for the selected character classes")

    alphabet = "".join(classes)
    chars = [secrets.choice(charset) for charset in classes]
    chars.extend(secrets.choice(alphabet) for _ in range(length - len(chars)))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)
