"""Offline BIP39 format validation, recovery and batch scanning.

All operations are deterministic and require no network access. Wordlists are
supplied by the caller as an ordered sequence of 2048 words, so no large static
lookup table is embedded in the source tree.
"""

from __future__ import annotations

import hashlib
import unicodedata
from dataclasses import dataclass, field
from typing import Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

WORDLIST_SIZES = (12, 15, 18, 21, 24)


def _strip_accents(text: str) -> str:
    decomposed = unicodedata.normalize("NFKD", text)
    return "".join(ch for ch in decomposed if not unicodedata.combining(ch))


def normalize_phrase(phrase: str) -> List[str]:
    """Normalize a mnemonic into a list of lowercase NFKD words."""
    cleaned = phrase.replace("\ufeff", " ").replace("\u00a0", " ")
    parts = cleaned.strip().lower().split()
    return [unicodedata.normalize("NFKD", part) for part in parts if part]


def _word_index(wordlist: Sequence[str]) -> Dict[str, int]:
    index: Dict[str, int] = {}
    for position, raw in enumerate(wordlist):
        key = unicodedata.normalize("NFKD", raw.strip().lower())
        if key and key not in index:
            index[key] = position
    return index


def _checksum_bits(entropy: bytes) -> int:
    digest = hashlib.sha256(entropy).digest()
    return digest[0]


def _bits_from_byte(value: int, width: int) -> List[int]:
    return [(value >> shift) & 1 for shift in range(width - 1, -1, -1)]


def _bits_from_entropy(entropy: bytes) -> List[int]:
    bits: List[int] = []
    for byte in entropy:
        bits.extend(_bits_from_byte(byte, 8))
    return bits


def _bits_to_int(bits: Sequence[int]) -> int:
    value = 0
    for bit in bits:
        value = (value << 1) | (bit & 1)
    return value


def _indices_to_bits(indices: Sequence[int]) -> List[int]:
    bits: List[int] = []
    for index in indices:
        bits.extend(_bits_from_byte(index, 11))
    return bits


def _entropy_from_bits(bits: Sequence[int]) -> bytes:
    out = bytearray()
    for start in range(0, len(bits), 8):
        chunk = bits[start:start + 8]
        if len(chunk) < 8:
            break
        out.append(_bits_to_int(chunk))
    return bytes(out)


def _lookup(wordlist: Sequence[str], index: int) -> str:
    if index < 0 or index >= len(wordlist):
        raise ValueError("word index outside of supplied wordlist")
    return wordlist[index]


def _phrase_indices(words: Sequence[str], index: Dict[str, int]) -> Tuple[List[int], List[str]]:
    indices: List[int] = []
    unknown: List[str] = []
    for word in words:
        key = unicodedata.normalize("NFKD", word)
        if key in index:
            indices.append(index[key])
        else:
            unknown.append(word)
    return indices, unknown


def _checksum_valid(indices: Sequence[int], wordlist_size: int) -> bool:
    total_bits = len(indices) * 11
    entropy_bits = total_bits * 32 // 33
    checksum_len = total_bits - entropy_bits
    bits = _indices_to_bits(indices)
    entropy = _entropy_from_bits(bits[:entropy_bits])
    expected = _checksum_bits(entropy)
    expected_bits = _bits_from_byte(expected, 8)[:checksum_len]
    return list(bits[entropy_bits:]) == expected_bits


@dataclass(frozen=True)
class RecoveryResult:
    """Outcome of validating or recovering a single mnemonic."""

    phrase: str
    valid: bool
    word_count: int
    reason: str = ""
    entropy_hex: str = ""
    missing_words: Tuple[int, ...] = ()
    candidates: Tuple[str, ...] = ()

    def as_dict(self) -> Dict[str, object]:
        return {
            "phrase": self.phrase,
            "valid": self.valid,
            "word_count": self.word_count,
            "reason": self.reason,
            "entropy_hex": self.entropy_hex,
            "missing_words": list(self.missing_words),
            "candidates": list(self.candidates),
        }


@dataclass
class ScanSummary:
    """Aggregated result of scanning a batch of candidate lines."""

    total: int = 0
    valid: int = 0
    invalid: int = 0
    recovered: int = 0
    results: List[RecoveryResult] = field(default_factory=list)

    def as_dict(self) -> Dict[str, object]:
        return {
            "total": self.total,
            "valid": self.valid,
            "invalid": self.invalid,
            "recovered": self.recovered,
            "results": [item.as_dict() for item in self.results],
        }


def validate_phrase(phrase: str, wordlist: Sequence[str]) -> RecoveryResult:
    """Validate a mnemonic against a BIP39 wordlist and checksum rules."""
    words = normalize_phrase(phrase)
    index = _word_index(wordlist)
    text = " ".join(words)
    if len(words) not in WORDLIST_SIZES:
        return RecoveryResult(
            phrase=text,
            valid=False,
            word_count=len(words),
            reason="unsupported word count",
        )
    indices, unknown = _phrase_indices(words, index)
    if unknown:
        return RecoveryResult(
            phrase=text,
            valid=False,
            word_count=len(words),
            reason="unknown words: " + ", ".join(unknown[:4]),
        )
    if not _checksum_valid(indices, len(wordlist)):
        return RecoveryResult(
            phrase=text,
            valid=False,
            word_count=len(words),
            reason="checksum mismatch",
        )
    bits = _indices_to_bits(indices)
    entropy_bits = len(bits) * 32 // 33
    entropy = _entropy_from_bits(bits[:entropy_bits])
    return RecoveryResult(
        phrase=text,
        valid=True,
        word_count=len(words),
        reason="ok",
        entropy_hex=entropy.hex(),
    )


def _candidate_from_indices(indices: Sequence[int], wordlist: Sequence[str]) -> str:
    return " ".join(_lookup(wordlist, value) for value in indices)


def recover_phrase(
    phrase: str,
    wordlist: Sequence[str],
    missing: Optional[Sequence[int]] = None,
    limit: int = 8,
) -> RecoveryResult:
    """Recover a mnemonic with one or more unknown positions.

    Positions may be given explicitly (1-based) or inferred from placeholder
    markers such as ``?``, ``*`` or ``_``. Candidates are produced by trying
    every wordlist entry at the missing positions and keeping those that pass
    the BIP39 checksum.
    """
    raw_words = phrase.replace("\ufeff", " ").replace("\u00a0", " ").strip().lower().split()
    markers = {"?", "*", "_", "-", "x"}
    inferred = [pos for pos, word in enumerate(raw_words, start=1) if word in markers]
    positions = sorted(set(missing or inferred))
    if not positions:
        return validate_phrase(phrase, wordlist)
    if len(raw_words) not in WORDLIST_SIZES:
        return RecoveryResult(
            phrase=" ".join(raw_words),
            valid=False,
            word_count=len(raw_words),
            reason="unsupported word count",
            missing_words=tuple(positions),
        )
    index = _word_index(wordlist)
    base: List[int] = []
    for pos, word in enumerate(raw_words, start=1):
        if pos in positions:
            base.append(0)
            continue
        key = unicodedata.normalize("NFKD", word)
        if key not in index:
            return RecoveryResult(
                phrase=" ".join(raw_words),
                valid=False,
                word_count=len(raw_words),
                reason="unknown word at position %d" % pos,
                missing_words=tuple(positions),
            )
        base.append(index[key])
    candidates: List[str] = []
    total = len(wordlist)
    if len(positions) == 1:
        slot = positions[0] - 1
        for value in range(total):
            trial = list(base)
            trial[slot] = value
            if _checksum_valid(trial, total):
                candidates.append(_candidate_from_indices(trial, wordlist))
                if len(candidates) >= limit:
                    break
    elif len(positions) == 2:
        first, second = positions[0] - 1, positions[1] - 1
        for a in range(total):
            for b in range(total):
                trial = list(base)
                trial[first] = a
                trial[second] = b
                if _checksum_valid(trial, total):
                    candidates.append(_candidate_from_indices(trial, wordlist))
                    if len(candidates) >= limit:
                        return _recovery_result(raw_words, positions, candidates)
    else:
        return RecoveryResult(
            phrase=" ".join(raw_words),
            valid=False,
            word_count=len(raw_words),
            reason="too many missing positions",
            missing_words=tuple(positions),
        )
    return _recovery_result(raw_words, positions, candidates)


def _recovery_result(
    raw_words: Sequence[str],
    positions: Sequence[int],
    candidates: Sequence[str],
) -> RecoveryResult:
    if not candidates:
        return RecoveryResult(
            phrase=" ".join(raw_words),
            valid=False,
            word_count=len(raw_words),
            reason="no checksum-valid candidate",
            missing_words=tuple(positions),
        )
    return RecoveryResult(
        phrase=candidates[0],
        valid=True,
        word_count=len(raw_words),
        reason="recovered",
        missing_words=tuple(positions),
        candidates=tuple(candidates),
    )


def _iter_entries(lines: Iterable[str]) -> Iterator[str]:
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        yield stripped


def scan_lines(lines: Iterable[str], wordlist: Sequence[str]) -> ScanSummary:
    """Validate or recover every candidate line in a batch."""
    summary = ScanSummary()
    for entry in _iter_entries(lines):
        summary.total += 1
        has_marker = any(word in {"?", "*", "_", "-"} for word in entry.lower().split())
        result = recover_phrase(entry, wordlist) if has_marker else validate_phrase(entry, wordlist)
        if result.valid:
            summary.valid += 1
            if result.reason == "recovered":
                summary.recovered += 1
        else:
            summary.invalid += 1
        summary.results.append(result)
    return summary


def generate_phrase(entropy: bytes, wordlist: Sequence[str]) -> str:
    """Build a mnemonic from caller-supplied entropy bytes (16..32 bytes)."""
    if len(entropy) not in (16, 20, 24, 28, 32):
        raise ValueError("entropy must be 16, 20, 24, 28 or 32 bytes")
    bits = _bits_from_entropy(entropy)
    checksum_len = len(entropy) * 8 // 32
    bits.extend(_bits_from_byte(_checksum_bits(entropy), 8)[:checksum_len])
    words: List[str] = []
    for start in range(0, len(bits), 11):
        words.append(_lookup(wordlist, _bits_to_int(bits[start:start + 11])))
    return " ".join(words)


def wordlist_from_text(text: str) -> List[str]:
    """Parse a wordlist file body into an ordered list of words."""
    words = [line.strip() for line in text.splitlines() if line.strip()]
    if len(words) != 2048:
        raise ValueError("wordlist must contain exactly 2048 words, got %d" % len(words))
    return words


def strip_accents(text: str) -> str:
    """Expose accent folding used during normalization."""
    return _strip_accents(text)
