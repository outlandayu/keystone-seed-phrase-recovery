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


def _emit(payload: object, as_json: bool) -> None:
    if as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
        return
    if isinstance(payload, dict):
        for key, value in payload.items():
            print("%s: %s" % (key, value))
    else:
        print(payload)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="keystone-seed-phrase",
        description="Offline keystone seed phrase validation, recovery and batch scanning.",
    )
    parser.add_argument("--wordlist", required=True, help="path to a 2048-word BIP39 wordlist")
    parser.add_argument("--json", action="store_true", help="emit machine readable JSON")
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="validate a single mnemonic")
    check.add_argument("phrase", nargs="+", help="mnemonic words")

    recover = sub.add_parser("recover", help="recover missing words in a mnemonic")
    recover.add_argument("phrase", nargs="+", help="mnemonic words with ? markers")
    recover.add_argument("--missing", help="comma separated 1-based positions")
    recover.add_argument("--limit", type=int, default=8, help="maximum candidates to report")

    scan = sub.add_parser("scan", help="batch validate a file of candidate lines")
    scan.add_argument("file", nargs="?", default="-", help="input file, or - for stdin")
    return parser


def _parse_positions(raw: Optional[str]) -> Optional[List[int]]:
    if not raw:
        return None
    positions: List[int] = []
    for chunk in raw.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        positions.append(int(chunk))
    return positions


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        wordlist = _load_wordlist(args.wordlist)
    except (OSError, ValueError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2

    if args.command == "check":
        result = validate_phrase(" ".join(args.phrase), wordlist)
        _emit(result.as_dict(), args.json)
        return 0 if result.valid else 1

    if args.command == "recover":
        positions = _parse_positions(args.missing)
        result = recover_phrase(" ".join(args.phrase), wordlist, missing=positions, limit=args.limit)
        _emit(result.as_dict(), args.json)
        return 0 if result.valid else 1

    if args.command == "scan":
        try:
            lines = _read_lines(args.file)
        except OSError as exc:
            print("error: %s" % exc, file=sys.stderr)
            return 2
        summary = scan_lines(lines, wordlist)
        _emit(summary.as_dict(), args.json)
        return 0

    parser.error("unknown command")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
