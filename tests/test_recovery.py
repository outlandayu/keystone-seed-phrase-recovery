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
        self.assertEqual(result.word_count, 12)
        self.assertEqual(result.entropy_hex, entropy.hex())

    def test_checksum_mismatch_is_reported(self) -> None:
        phrase = generate_phrase(bytes(range(16)), self.wordlist)
        words = phrase.split()
        words[-1] = "ability" if words[-1] != "ability" else "abandon"
        result = validate_phrase(" ".join(words), self.wordlist)
        self.assertFalse(result.valid)
        self.assertEqual(result.reason, "checksum mismatch")

    def test_normalize_phrase_folds_case_and_spacing(self) -> None:
        self.assertEqual(normalize_phrase("  Abandon\tABILITY  "), ["abandon", "ability"])

    def test_wordlist_parser_requires_2048_words(self) -> None:
        with self.assertRaises(ValueError):
            wordlist_from_text("abandon\nability\n")


class RecoveryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.wordlist = build_sample_wordlist()

    def test_recovers_single_missing_word(self) -> None:
        entropy = bytes(range(16))
        phrase = generate_phrase(entropy, self.wordlist)
        words = phrase.split()
        expected = words[3]
        words[3] = "?"
        result = recover_phrase(" ".join(words), self.wordlist, limit=4)
        self.assertTrue(result.valid)
        self.assertEqual(result.reason, "recovered")
        self.assertIn(expected, result.candidates[0].split())

    def test_scan_lines_aggregates_valid_and_invalid(self) -> None:
        entropy = bytes(range(16))
        good = generate_phrase(entropy, self.wordlist)
        bad_words = good.split()
        bad_words[-1] = "ability" if bad_words[-1] != "ability" else "abandon"
        lines = ["# comment", "", good, " ".join(bad_words)]
        summary = scan_lines(lines, self.wordlist)
        self.assertEqual(summary.total, 2)
        self.assertEqual(summary.valid, 1)
        self.assertEqual(summary.invalid, 1)


if __name__ == "__main__":
    unittest.main()
