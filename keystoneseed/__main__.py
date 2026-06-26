"""Command line interface for keystone-seed-phrase."""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional, Sequence

from .core import recover_phrase, scan_lines, validate_phrase, wordlist_from_text


def _load_wordlist(path: str) -> List[str]:
    with open(path, "r", encoding="utf-8") as handle:
        return wordlist_from_text(handle.read())


def _read_lines(path: Optional[str]) -> List[str]:
    if path is None or path == "-":
        return sys.stdin.read().splitlines()
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read().splitlines()

