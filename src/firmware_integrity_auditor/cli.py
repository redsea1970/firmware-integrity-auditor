"""Command-line interface."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from firmware_integrity_auditor.auditor import audit_firmware
from firmware_integrity_auditor.manifest import build_manifest
from firmware_integrity_auditor.storage import load_manifest, save_manifest


def create_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="firmware-auditor",
        description="Firmware integrity auditor based on SHA-256.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    baseline_parser = subparsers.add_parser(
        "baseline",
        help="Create a SHA-256 baseline manifest.",
    )
    baseline_parser.add_argument("directory", type=Path)
    baseline_parser.add_argument(
        "--output",
        type=Path,
        default=Path("baseline.json"),
    )

    audit_parser = subparsers.add_parser(
        "audit",
        help="Compare firmware files against a baseline.",
    )
    audit_parser.add_argument("directory", type=Path)
    audit_parser.add_argument(
        "--baseline",
        type=Path,
        default=Path("baseline.json"),
    )
    audit_parser.add_argument(
        "--output",
        type=Path,
        help="Optional JSON report path.",
    )

    return parser


def main() -> int:
    parser = create_parser()
    args = parser.parse_args()

    try:
        if args.command == "baseline":
            manifest = build_manifest(args.directory)
            save_manifest(manifest, args.output)
            print(f"Baseline created: {args.output}")
            print(f"Files recorded: {len(manifest['files'])}")
            return 0

        manifest = load_manifest(args.baseline)
        result = audit_firmware(args.directory, manifest)
        report = json.dumps(result, indent=2, ensure_ascii=False)

        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(report + "\n", encoding="utf-8")
            print(f"Report saved: {args.output}")

        print(report)
        return 0 if result["status"] == "CLEAN" else 1

    except (OSError, ValueError, TypeError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())