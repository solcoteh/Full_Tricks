# Hash_Fixer

**Repository:** [solcoteh/Hash_Fixer](https://github.com/solcoteh/Hash_Fixer)

## Overview

Hash_Fixer is a small Python 3 command-line tool that repairs damaged or corrupted hash strings before verification or cracking. It handles two common problems: non-hexadecimal characters that slipped into the hash, and uppercase hexadecimal digits (`A-F`).

## What It Does

1. Prompts for a hash string.
2. Finds illegal characters (anything outside `0-9`, `a-f`, `A-F`) and optionally removes them.
3. Finds uppercase hex digits (`A-F`) and lets you either delete them or convert the whole string to lowercase.

## Usage

```bash
git clone https://github.com/solcoteh/Hash_Fixer
cd Hash_Fixer
python3 Hash_Fixer.py
```

```text
Enter the text: 1AbCdEf2

Found 3 uppercase characters: A, C, E
Do you want to delete them? (Y/N): y
Text after removing uppercase characters: 1bdf2
```

## Requirements

- Python 3 (standard library only)

## Related Notes

- [Password-Attacks.md](../Password-Attacks/Password-Attacks.md) — hashing and password-cracking workflow
