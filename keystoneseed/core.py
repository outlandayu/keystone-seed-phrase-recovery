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
