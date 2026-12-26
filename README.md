# Firmware Integrity Auditor

Educational read-only tool for checking firmware file integrity using SHA-256.

## Purpose

Firmware Integrity Auditor creates a trusted baseline of firmware files and compares subsequent scans against it. It reports modified, missing, and newly added files without changing the scanned firmware.

## Features

- Recursive directory scanning.
- SHA-256 hashing with streaming reads (1 MiB chunks).
- JSON baseline generation and validation.
- Detection of modified, missing, and added files.
- JSON audit reports.
- Read-only scanning; symbolic links are skipped.
- Meaningful process exit codes.

## Architecture

```text
src/firmware_integrity_auditor/
    __init__.py
    __main__.py
    hashing.py
    manifest.py
    auditor.py
    storage.py
    cli.py
tests/
    test_core.py
examples/
    sample-firmware/
        boot.bin
        kernel.bin
    baseline.json
pyproject.toml
.gitignore
README.md
```

## How it works

```mermaid
flowchart TD
    A[Firmware directory] --> B[Recursive file scanner]
    B --> C[SHA-256 hashing]
    C --> D[Baseline JSON]
    D --> E[Integrity auditor]
    B --> E
    E --> F[Compare file hashes and sizes]
    F --> G[Audit report]
    G --> H[Clean or changes detected]
```

## Requirements

- Python 3.13 or newer.
- No third-party runtime dependencies.

## Installation

Clone the repository, then run:

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
```

## Usage

### Create a baseline

```powershell
firmware-auditor baseline examples\sample-firmware --output examples\baseline.json
```

### Audit firmware against a baseline

```powershell
firmware-auditor audit examples\sample-firmware --baseline examples\baseline.json --output reports\audit.json
```

### Audit results

The JSON report contains:

- `CLEAN` — no differences detected.
- `CHANGES_DETECTED` — modified, missing, or added files were found.
- Lists of unchanged, modified, missing, and added files.

Exit codes:

| Code | Meaning |
|---|---|
| 0 | Audit completed; no changes detected |
| 1 | Changes detected |
| 2 | Execution or input error |

## Technology stack

| Technology | Purpose |
|---|---|
| Python 3.13 | Core implementation |
| hashlib | SHA-256 calculation |
| pathlib | File system operations |
| json | Baseline and report storage |
| argparse | Command-line interface |
| pytest | Automated testing |
| Ruff | Code quality checks |
| mypy | Static type checking |

## Verification

Run the project checks:

```powershell
ruff check .
mypy src tests
pytest -q
```

Current test suite: 7 automated tests.

## Security considerations and limitations

- SHA-256 detects changes relative to a trusted baseline; it does not establish firmware authenticity.
- A baseline must be generated from a trusted source and protected against unauthorized modification.
- The tool does not verify digital signatures or manufacturer certificates.
- It does not analyze firmware behavior or detect malware.
- Symbolic links are excluded from directory scanning.
- This is an educational integrity auditing tool, not a certified firmware security solution.

Educational project. Initial implementation developed with AI assistance.