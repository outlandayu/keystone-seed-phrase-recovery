"""Offline BIP39 format validation, recovery and batch scanning.

All operations are deterministic and require no network access. Wordlists are
supplied by the caller as an ordered sequence of 2048 words, so no large static
lookup table is embedded in the source tree.
"""

from __future__ import annotations

import hashlib
import unicodedata
from dataclasses import dataclass, field
