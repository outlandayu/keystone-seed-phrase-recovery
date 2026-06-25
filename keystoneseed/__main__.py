"""Command line interface for keystone-seed-phrase."""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional, Sequence

from .core import recover_phrase, scan_lines, validate_phrase, wordlist_from_text


