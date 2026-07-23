"""Unit tests for offline BIP39 validation and recovery."""

import unittest

from keystoneseed.core import (
    generate_phrase,
    normalize_phrase,
    recover_phrase,
    scan_lines,
    validate_phrase,
    wordlist_from_text,
)


def build_sample_wordlist() -> list:
    words = ["w%04d" % index for index in range(2048)]
    words[0] = "abandon"
    words[1] = "ability"
    words[2] = "able"
    words[3] = "about"
    words[4] = "above"
    words[5] = "absent"
    words[6] = "absorb"
    words[7] = "abstract"
    return words


class ValidationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.wordlist = build_sample_wordlist()

    def test_generated_phrase_round_trips(self) -> None:
        entropy = bytes(range(16))
        phrase = generate_phrase(entropy, self.wordlist)
        result = validate_phrase(phrase, self.wordlist)
        self.assertTrue(result.valid)
