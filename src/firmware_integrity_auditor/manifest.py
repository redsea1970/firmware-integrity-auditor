"""Firmware baseline manifest generation."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import TypedDict

from firmware_integrity_auditor.hashing import calculate_sha256


class FileRecord(TypedDict):
    sha256: str
    size: int


class FirmwareManifest(TypedDict):
    algorithm: str
    created_at: str
    files: dict[str, FileRecord]


def build_manifest(root: Path) -> FirmwareManifest:
    """Build a SHA-256 baseline manifest for all regular files in a directory."""
    root = root.resolve()

    if not root.is_dir():
        raise NotADirectoryError(f"Firmware directory does not exist: {root}")

    records: dict[str, FileRecord] = {}

    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue

        relative_path = path.relative_to(root).as_posix()
        records[relative_path] = {
            "sha256": calculate_sha256(path),
            "size": path.stat().st_size,
        }

    return {
        "algorithm": "SHA-256",
        "created_at": datetime.now(UTC).isoformat(),
        "files": records,
    }