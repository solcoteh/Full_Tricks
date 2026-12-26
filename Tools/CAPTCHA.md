# CAPTCHA

**Repository:** [solcoteh/CAPTCHA](https://github.com/solcoteh/CAPTCHA)

## Overview

CAPTCHA is a bilingual (English/Persian) documentation repository that consolidates seven Persian research documents into a single technical reference on CAPTCHA security. It is not executable software — it is a research and reference resource for security engineers, developers, and reviewers.

## What It Covers

- CAPTCHA types and attack surfaces.
- Conceptual bypass categories (implementation flaws, OCR/CV/speech solving, human relay, silent bypass).
- Reported research claims and their limitations.
- Defensive architecture: server-side verification, one-time tokens, replay prevention, context binding, rate limiting, risk scoring, behavioral signals.
- Monitoring, metrics, testing/red-team practice, accessibility, privacy, and legal considerations.

## Repository Layout

| Path | Description |
|---|---|
| `en/CAPTCHA.md` | Main English technical reference |
| `fa/CAPTCHA.md` | Persian edition of the reference |
| `extracted/` | Raw extracted source material (`SRC-001` … `SRC-007`) |
| `en/sources/`, `fa/sources/` | Source manifest, evidence map, cross-source analysis, URL inventory |
| `en/reports/`, `fa/reports/` | Coverage, validation, and translation reports |

## Related Notes

- [Web-Exploit.md](../Web-Exploit/Web-Exploit.md) — web enumeration and bot-defense context
