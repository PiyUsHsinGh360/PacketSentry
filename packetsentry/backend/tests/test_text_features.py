"""Tests for app.features.text_features (Stage 8's generic string helpers)."""
import math

from app.features.text_features import digit_ratio, shannon_entropy, unique_character_ratio


# --- shannon_entropy ---


def test_empty_string_has_zero_entropy():
    assert shannon_entropy("") == 0.0


def test_single_repeated_character_has_zero_entropy():
    assert shannon_entropy("aaaaaaaa") == 0.0


def test_two_equally_likely_characters_have_entropy_of_one_bit():
    # "abab" -> p(a)=p(b)=0.5 -> H = -(0.5*log2(0.5) + 0.5*log2(0.5)) = 1.0
    assert math.isclose(shannon_entropy("abab"), 1.0)


def test_four_equally_likely_distinct_characters_have_entropy_of_two_bits():
    assert math.isclose(shannon_entropy("abcd"), 2.0)


def test_natural_language_word_has_lower_entropy_than_random_looking_string():
    natural = shannon_entropy("wwwexamplecom")
    random_looking = shannon_entropy("q7zx9mvb2ktla")
    assert random_looking > natural


def test_entropy_is_deterministic():
    text = "kx82fjq0zmabc"
    assert shannon_entropy(text) == shannon_entropy(text)


# --- unique_character_ratio ---


def test_empty_string_has_zero_unique_ratio():
    assert unique_character_ratio("") == 0.0


def test_all_unique_characters_has_ratio_one():
    assert unique_character_ratio("abcdef") == 1.0


def test_all_repeated_characters_has_low_ratio():
    assert unique_character_ratio("aaaaaa") == 1 / 6


# --- digit_ratio ---


def test_empty_string_has_zero_digit_ratio():
    assert digit_ratio("") == 0.0


def test_all_digits_has_ratio_one():
    assert digit_ratio("123456") == 1.0


def test_no_digits_has_ratio_zero():
    assert digit_ratio("example") == 0.0


def test_mixed_digit_ratio_is_correct():
    assert digit_ratio("abc123") == 0.5
