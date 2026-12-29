import json
import runpy
from pathlib import Path

import pytest

from firmware_integrity_auditor.cli import main


def test_baseline_command(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    (firmware / "boot.bin").write_bytes(b"boot")
    output = tmp_path / "baseline.json"

    monkeypatch.setattr(
        "sys.argv",
        ["firmware-auditor", "baseline", str(firmware), "--output", str(output)],
    )

    assert main() == 0
    assert output.is_file()
    assert json.loads(output.read_text(encoding="utf-8"))["algorithm"] == "SHA-256"
    assert "Files recorded: 1" in capsys.readouterr().out


def test_audit_command_clean(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    (firmware / "boot.bin").write_bytes(b"boot")

    baseline = tmp_path / "baseline.json"
    report = tmp_path / "reports" / "audit.json"

    monkeypatch.setattr(
        "sys.argv",
        ["firmware-auditor", "baseline", str(firmware), "--output", str(baseline)],
    )
    assert main() == 0

    monkeypatch.setattr(
        "sys.argv",
        [
            "firmware-auditor",
            "audit",
            str(firmware),
            "--baseline",
            str(baseline),
            "--output",
            str(report),
        ],
    )

    assert main() == 0
    assert json.loads(report.read_text(encoding="utf-8"))["status"] == "CLEAN"
    assert '"status": "CLEAN"' in capsys.readouterr().out


def test_audit_command_detects_changes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    image = firmware / "boot.bin"
    image.write_bytes(b"original")

    baseline = tmp_path / "baseline.json"

    monkeypatch.setattr(
        "sys.argv",
        ["firmware-auditor", "baseline", str(firmware), "--output", str(baseline)],
    )
    assert main() == 0

    image.write_bytes(b"modified")

    monkeypatch.setattr(
        "sys.argv",
        ["firmware-auditor", "audit", str(firmware), "--baseline", str(baseline)],
    )

    assert main() == 1


def test_baseline_command_handles_missing_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    missing = tmp_path / "missing"

    monkeypatch.setattr(
        "sys.argv",
        ["firmware-auditor", "baseline", str(missing)],
    )

    assert main() == 2
    assert "Error:" in capsys.readouterr().err


def test_audit_command_handles_missing_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    firmware = tmp_path / "firmware"
    firmware.mkdir()

    monkeypatch.setattr(
        "sys.argv",
        [
            "firmware-auditor",
            "audit",
            str(firmware),
            "--baseline",
            str(tmp_path / "missing.json"),
        ],
    )

    assert main() == 2
    assert "Error:" in capsys.readouterr().err



def test_module_entrypoint(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    (firmware / "boot.bin").write_bytes(b"boot")
    baseline = tmp_path / "baseline.json"

    monkeypatch.setattr(
        "sys.argv",
        ["firmware-auditor", "baseline", str(firmware), "--output", str(baseline)],
    )

    with pytest.raises(SystemExit) as exc_info:
        runpy.run_module("firmware_integrity_auditor", run_name="__main__")

    assert exc_info.value.code == 0
    assert baseline.is_file()
