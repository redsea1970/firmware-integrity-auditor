from pathlib import Path

import pytest

from firmware_integrity_auditor.auditor import audit_firmware
from firmware_integrity_auditor.hashing import calculate_sha256
from firmware_integrity_auditor.manifest import build_manifest
from firmware_integrity_auditor.storage import load_manifest, save_manifest


def test_calculate_sha256(tmp_path: Path) -> None:
    file_path = tmp_path / "firmware.bin"
    file_path.write_bytes(b"abc")

    assert calculate_sha256(file_path) == (
        "ba7816bf8f01cfea414140de5dae2223"
        "b00361a396177a9cb410ff61f20015ad"
    )


def test_build_manifest(tmp_path: Path) -> None:
    (tmp_path / "boot.bin").write_bytes(b"boot")
    nested = tmp_path / "system"
    nested.mkdir()
    (nested / "kernel.bin").write_bytes(b"kernel")

    manifest = build_manifest(tmp_path)

    assert manifest["algorithm"] == "SHA-256"
    assert set(manifest["files"]) == {"boot.bin", "system/kernel.bin"}
    assert manifest["files"]["boot.bin"]["size"] == 4


def test_audit_clean_firmware(tmp_path: Path) -> None:
    (tmp_path / "boot.bin").write_bytes(b"boot")
    baseline = build_manifest(tmp_path)

    result = audit_firmware(tmp_path, baseline)

    assert result["status"] == "CLEAN"
    assert result["unchanged"] == ["boot.bin"]


def test_audit_detects_modified_added_and_missing_files(
    tmp_path: Path,
) -> None:
    (tmp_path / "modified.bin").write_bytes(b"original")
    (tmp_path / "missing.bin").write_bytes(b"will be removed")
    baseline = build_manifest(tmp_path)

    (tmp_path / "modified.bin").write_bytes(b"changed")
    (tmp_path / "missing.bin").unlink()
    (tmp_path / "added.bin").write_bytes(b"new file")

    result = audit_firmware(tmp_path, baseline)

    assert result["status"] == "CHANGES_DETECTED"
    assert result["modified"] == ["modified.bin"]
    assert result["missing"] == ["missing.bin"]
    assert result["added"] == ["added.bin"]


def test_manifest_storage_round_trip(tmp_path: Path) -> None:
    (tmp_path / "firmware.bin").write_bytes(b"firmware")
    manifest = build_manifest(tmp_path)

    output = tmp_path / "reports" / "baseline.json"
    save_manifest(manifest, output)
    loaded = load_manifest(output)

    assert loaded == manifest


def test_load_manifest_rejects_invalid_checksum(tmp_path: Path) -> None:
    invalid = tmp_path / "invalid.json"
    invalid.write_text(
        '{"algorithm":"SHA-256","created_at":"now",'
        '"files":{"firmware.bin":{"sha256":"invalid","size":1}}}',
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="Invalid SHA-256 checksum"):
        load_manifest(invalid)


def test_build_manifest_rejects_missing_directory(tmp_path: Path) -> None:
    with pytest.raises(NotADirectoryError):
        build_manifest(tmp_path / "missing")