"""Firmware integrity comparison."""

from __future__ import annotations

from pathlib import Path
from typing import TypedDict

from firmware_integrity_auditor.hashing import calculate_sha256
from firmware_integrity_auditor.manifest import FirmwareManifest


class AuditResult(TypedDict):
    status: str
    checked: int
    unchanged: list[str]
    modified: list[str]
    missing: list[str]
    added: list[str]


def audit_firmware(root: Path, baseline: FirmwareManifest) -> AuditResult:
    """Compare firmware files against a trusted baseline manifest."""
    root = root.resolve()

    if not root.is_dir():
        raise NotADirectoryError(f"Firmware directory does not exist: {root}")

    if baseline.get("algorithm") != "SHA-256":
        raise ValueError("Unsupported checksum algorithm")

    expected = baseline["files"]
    current: dict[str, str] = {}

    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue

        relative_path = path.relative_to(root).as_posix()
        current[relative_path] = calculate_sha256(path)

    expected_paths = set(expected)
    current_paths = set(current)

    unchanged = sorted(
        path for path in expected_paths & current_paths
        if expected[path]["sha256"] == current[path]
    )
    modified = sorted(
        path for path in expected_paths & current_paths
        if expected[path]["sha256"] != current[path]
    )
    missing = sorted(expected_paths - current_paths)
    added = sorted(current_paths - expected_paths)

    status = (
        "CLEAN"
        if not modified and not missing and not added
        else "CHANGES_DETECTED"
    )

    return {
        "status": status,
        "checked": len(current),
        "unchanged": unchanged,
        "modified": modified,
        "missing": missing,
        "added": added,
    }