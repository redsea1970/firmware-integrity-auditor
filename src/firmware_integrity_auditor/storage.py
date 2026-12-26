"""JSON manifest storage."""

from __future__ import annotations

import json
from pathlib import Path
from typing import cast

from firmware_integrity_auditor.manifest import FirmwareManifest


def save_manifest(manifest: FirmwareManifest, output_path: Path) -> None:
    """Save a firmware manifest as JSON."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = output_path.with_name(output_path.name + ".tmp")

    try:
        temporary_path.write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        temporary_path.replace(output_path)
    finally:
        temporary_path.unlink(missing_ok=True)


def load_manifest(input_path: Path) -> FirmwareManifest:
    """Load and validate a firmware manifest."""
    data = json.loads(input_path.read_text(encoding="utf-8"))

    if not isinstance(data, dict):
        raise TypeError("Manifest must be a JSON object")

    if data.get("algorithm") != "SHA-256":
        raise ValueError("Unsupported or missing checksum algorithm")

    if not isinstance(data.get("created_at"), str):
        raise TypeError("Manifest creation timestamp is missing")

    files = data.get("files")
    if not isinstance(files, dict):
        raise TypeError("Manifest files must be a JSON object")

    for name, record in files.items():
        if not isinstance(name, str) or not isinstance(record, dict):
            raise TypeError("Invalid file record")

        checksum = record.get("sha256")
        size = record.get("size")

        if (
            not isinstance(checksum, str)
            or len(checksum) != 64
            or any(char not in "0123456789abcdef" for char in checksum)
        ):
            raise ValueError(f"Invalid SHA-256 checksum for: {name}")

        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise ValueError(f"Invalid file size for: {name}")

    return cast(FirmwareManifest, data)
