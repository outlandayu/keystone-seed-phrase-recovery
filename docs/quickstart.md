# Quickstart

1. Place a 2048-word BIP39 list at `words.txt` next to your backups.
2. Run `keystone-seed-phrase --wordlist words.txt check` followed by the mnemonic words.
3. Replace lost words with `?` and run the `recover` subcommand.
4. Run `scan backups.txt --json` to validate a whole file of candidates.
