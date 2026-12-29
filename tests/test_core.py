from pathlib import Path

import pytest

from firmware_integrity_auditor.auditor import audit_firmware
from firmware_integrity_auditor.hashing import calculate_sha256
from firmware_integrity_auditor.manifest import FirmwareManifest, build_manifest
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

def test_audit_rejects_missing_directory(tmp_path: Path) -> None:
    baseline: FirmwareManifest = {
        "algorithm": "SHA-256",
        "created_at": "2026-01-01T00:00:00+00:00",
        "files": {},
    }

    with pytest.raises(NotADirectoryError):
        audit_firmware(tmp_path / "missing", baseline)


def test_audit_rejects_unsupported_algorithm(tmp_path: Path) -> None:
    baseline: FirmwareManifest = {
        "algorithm": "MD5",
        "created_at": "2026-01-01T00:00:00+00:00",
        "files": {},
    }

    with pytest.raises(ValueError, match="Unsupported checksum algorithm"):
        audit_firmware(tmp_path, baseline)


def test_build_manifest_skips_symlinks(tmp_path: Path) -> None:
    target = tmp_path / "firmware.bin"
    target.write_bytes(b"firmware")
    link = tmp_path / "firmware-link.bin"

    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("Symbolic links are unavailable")

    manifest = build_manifest(tmp_path)

    assert set(manifest["files"]) == {"firmware.bin"}

@pytest.mark.parametrize(
    ("content", "error_type", "error"),
    [
        ("[]", TypeError, "Manifest must be a JSON object"),
        (
            '{"algorithm":"MD5","created_at":"now","files":{}}',
            ValueError,
            "Unsupported or missing checksum algorithm",
        ),
        (
            '{"algorithm":"SHA-256","created_at":1,"files":{}}',
            TypeError,
            "Manifest creation timestamp is missing",
        ),
        (
            '{"algorithm":"SHA-256","created_at":"now","files":[]}',
            TypeError,
            "Manifest files must be a JSON object",
        ),
        (
            '{"algorithm":"SHA-256","created_at":"now","files":{"x.bin":[]}}',
            TypeError,
            "Invalid file record",
        ),
        (
            (
                '{"algorithm":"SHA-256","created_at":"now",'
                '"files":{"x.bin":{"sha256":"'
                'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",'
                '"size":-1}}}'
            ),
            ValueError,
            "Invalid file size",
        ),
    ],
)
def test_load_manifest_rejects_invalid_structure(
    tmp_path: Path,
    content: str,
    error_type: type[Exception],
    error: str,
) -> None:
    manifest_path = tmp_path / "invalid.json"
    manifest_path.write_text(content, encoding="utf-8")

    with pytest.raises(error_type, match=error):
        load_manifest(manifest_path)
