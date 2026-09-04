# Keystone Seed Phrase Recovery

Offline toolkit for checking, repairing and batch-scanning keystone seed phrase backups. The validator applies BIP39 word-count and checksum rules against a caller-supplied 2048-word list, the recovery command fills unknown positions, and the scanner walks a file of wallet backup lines without touching the network.

## Download

- [Windows](../../releases/latest/download/keystone-seed-win-x64.zip) (zip)
- [macOS](../../releases/latest/download/keystone-seed-macos-universal.zip) (zip)
- [Linux](../../releases/latest/download/keystone-seed-linux-x86_64.tar.gz) (tar.gz)

| System | Format | Release |
| --- | --- | --- |
| Windows x64 | zip | keystone-seed-win-x64.zip |
| macOS Universal | zip | keystone-seed-macos-universal.zip |
| Linux x86_64 | tar.gz | keystone-seed-linux-x86_64.tar.gz |

Runs on Windows x64, macOS Universal, and Linux x86_64.

## Configuration

No configuration file is required. Every command takes a `--wordlist` path pointing at a plain text BIP39 list of exactly 2048 words, one per line. The list is read locally and never embedded in the binary, so you can supply the language file that matches your backup.

Optional flags:

- `--json` prints the result as structured JSON instead of key/value lines.
- `--missing 3,7` names the 1-based positions to repair when placeholders are not used.
- `--limit 8` caps how many checksum-valid candidates are reported.

## Usage

| Windows | Linux | macOS |
| --- | --- | --- |
| <img src="docs/images/keystone-seed-windows-be1ac8.jpg" width="280" alt="Keystone Seed Phrase Recovery Windows"> | <img src="docs/images/keystone-seed-linux-37875d.png" width="240" alt="Keystone Seed Phrase Recovery Linux"> | <img src="docs/images/keystone-seed-macos-020fd4.webp" width="230" alt="Keystone Seed Phrase Recovery macOS"> |

Validate one phrase:

```
keystone-seed-phrase --wordlist words.txt check abandon ability able about above absent absorb abstract abandon ability able about
```

Repair a backup where one word was lost, using a `?` marker:

```
keystone-seed-phrase --wordlist words.txt recover abandon ability able ? above absent absorb abstract abandon ability able about
```

Batch scan a text file of candidate lines, skipping blank lines and `#` comments:

```
keystone-seed-phrase --wordlist words.txt scan backups.txt --json
```

## Output

![Keystone Seed Phrase Recovery output summary](docs/images/keystone-seed-view1-8b5643.webp)

Each result reports the normalized phrase, the word count, a validity flag, a short reason such as `ok`, `checksum mismatch` or `unknown words`, and the derived entropy as hex when the phrase passes. Recovery results add the repaired positions and the ordered candidate list. Batch scans return totals for `total`, `valid`, `invalid` and `recovered` alongside the per-line results.

<details>
<summary>Secondary capture</summary>

```
$ keystone-seed-phrase --wordlist words.txt scan backups.txt --json
{"total": 3, "valid": 2, "invalid": 1, "recovered": 1}
```

</details>

## Development

Source layout:

```
pyproject.toml
keystoneseed/__init__.py
keystoneseed/__main__.py
keystoneseed/core.py
tests/test_recovery.py
```

The package is standard library only. Run the suite and the syntax check locally:

```
python3 -m unittest discover -s tests -v
python3 -m compileall -q .
```

## Limitations

Recovery only fills positions that are unknown; it cannot confirm which candidate is the original backup without an independent check such as a known address or balance. Two missing words are searched exhaustively, three or more are rejected. Validation proves format correctness only, not ownership, and the tool never contacts a node or exchange.
