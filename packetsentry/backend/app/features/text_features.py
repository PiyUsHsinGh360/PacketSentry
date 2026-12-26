"""
Generic string-statistics helpers (Stage 8).

These are deliberately NOT DNS-specific - they operate on any string
and are useful to any future feature/detector that needs to reason
about how "random" or "structured" a piece of text looks (DNS query
names today; could equally apply to User-Agent strings, HTTP paths,
TLS SNI values, etc. in later stages). Living in `app.features`
(rather than inside a detector) keeps this a reusable measurement, not
detector-only logic - see docs/DECISION_LOG.md.

Pure, deterministic functions only - no state, no I/O.
"""
from __future__ import annotations

import math
from collections import Counter


def shannon_entropy(text: str) -> float:
    """
    Shannon entropy of `text`, in bits per character.

    Formula: H = -sum(p_i * log2(p_i)) for each distinct character i,
    where p_i is that character's frequency in `text`.

    Input: any string. Output range: 0.0 (every character identical,
    e.g. "aaaa") up to log2(len(unique_characters)) - for typical
    DNS-label alphabets (lowercase letters + digits + hyphen, ~37
    symbols) the practical ceiling is a little over 5.0 bits/char for
    a long, perfectly uniform-random label.

    Interpretation: higher entropy means the character distribution is
    closer to uniform/random-looking. Lower entropy means characters
    repeat more predictably (natural-language words, repeated
    characters, simple patterns).

    Limitations: this measures character-frequency randomness only -
    it says nothing about whether the string is actually
    base32/base64/hex-encoded data, and a short string's entropy is
    statistically noisy (a 4-character string can only take a small
    number of distinct entropy values). It is one signal among several,
    never proof of encoding or tunneling on its own - see
    docs/DETECTION_CATALOG.md.
    """
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    entropy = 0.0
    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return entropy


def unique_character_ratio(text: str) -> float:
    """
    Ratio of distinct characters to total length, in [0.0, 1.0].
    0.0 for an empty string (nothing to measure, not undefined/NaN).
    A high ratio can indicate encoded/random-looking data; a low ratio
    can indicate repeated characters or a short, real alphabet.
    """
    if not text:
        return 0.0
    return len(set(text)) / len(text)


def digit_ratio(text: str) -> float:
    """Ratio of ASCII digit characters to total length, in [0.0, 1.0].
    0.0 for an empty string."""
    if not text:
        return 0.0
    return sum(1 for ch in text if ch.isdigit()) / len(text)
