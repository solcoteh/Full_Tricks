# AzaziL_zip-slip_Tool

**Repository:** [solcoteh/AzaziL_zip-slip_Tool](https://github.com/solcoteh/AzaziL_zip-slip_Tool)

## Overview

AzaziL_zip-slip_Tool is a Python command-line tool that generates archives containing directory-traversal filenames — the classic **Zip Slip** payload — to demonstrate and test unsafe archive extraction. It is based on the original `evilarc` tool.

## What It Does

- Wraps any input file or directory in an archive whose stored path traverses upward (`../` on Unix, `..\` on Windows).
- Supports `zip`, `jar`, `tar`, `tar.gz`, `tar.bz2`, and `tgz` output based on the output extension.
- Allows configuring traversal depth, target OS path style, and a custom path prefix.

## Options

| Option | Description | Default |
|---|---|---|
| `-f`, `--output-file` | Output archive name/extension | `AzaziL.zip` |
| `-d`, `--depth` | Number of directories to traverse | `8` |
| `-o`, `--os` | Target OS path style (`win` or `unix`) | `win` |
| `-p`, `--path` | Custom path appended after traversal | none |

## Usage

```bash
python3 AzaziL_zip-slip_tool.py [options] input_file
```

Examples:

```bash
# zip with 5 levels of traversal
python3 AzaziL_zip-slip_tool.py -f payload.zip -d 5 payload.txt

# tar.gz with a custom path
python3 AzaziL_zip-slip_tool.py -f backup.tar.gz -d 5 -p 'database/backups/' backup.sql

# jar targeting Unix path style
python3 AzaziL_zip-slip_tool.py -f app.jar -d 3 -o unix App.class
```

## Related Notes

- [Web-Exploit.md](../Web-Exploit/Web-Exploit.md) — web exploitation techniques
- [LFI-RFI/](../Web-Exploit/LFI-RFI/README.md) — file inclusion techniques

> Use only against systems you are authorized to test.
