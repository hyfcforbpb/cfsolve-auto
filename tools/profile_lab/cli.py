"""Maintenance-only ProfileLab command line interface."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import tempfile
from collections.abc import Sequence
from pathlib import Path

from tools.profile_lab.driver import create_playwright_driver
from tools.profile_lab.native_capture import (
    NativeCapture,
    NativeCapabilityStatus,
    create_native_capture_proxy,
    redacted_target_id,
)
from tools.profile_lab.registry import TargetRegistry


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m profile_lab")
    commands = parser.add_subparsers(dest="command", required=True)
    capture = commands.add_parser("capture", help="Run an explicitly authorized capture")
    capture.add_argument("--target", required=True, help="Authorized registry target ID")
    capture.add_argument("--registry", required=True, type=Path, help="Registry JSON path")
    capture.add_argument(
        "--live",
        action="store_true",
        help="Explicitly run the maintenance Playwright capture path",
    )
    capture.add_argument("--output", type=Path, help="Candidate output directory (PASS only)")
    capture.add_argument(
        "--base-profile",
        default="chrome_capture_160",
        choices=("chrome_capture_160",),
        help="Experimental capture label; not a stability claim",
    )
    validate = commands.add_parser("validate", help="Run native candidate acceptance")
    validate.add_argument("--target", required=True, help="Authorized registry target ID")
    validate.add_argument("--registry", required=True, type=Path, help="Registry JSON path")
    validate.add_argument("--candidate", required=True, type=Path, help="Candidate directory")
    validate.add_argument("--output", required=True, type=Path, help="Evidence JSON output")
    return parser


def _emit(status: str, target: str, reason: str) -> None:
    """Emit an allowlisted result, never registry authorization or oracle secrets."""
    print(json.dumps({"status": status, "target": target, "reason": reason}, sort_keys=True))


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    safe_target = redacted_target_id(args.target)
    try:
        registry = TargetRegistry.load(args.registry)
    except (OSError, ValueError, json.JSONDecodeError):
        _emit("REJECTED", safe_target, "Registry could not be validated.")
        return 2
    target = next((item for item in registry.targets if item.id == args.target), None)
    if target is None:
        _emit("REJECTED", safe_target, "Target ID is not present in the authorized registry.")
        return 2

    if args.command == "validate":
        try:
            profile_bytes = args.candidate.joinpath("profile.json").read_bytes()
            answers_bytes = args.candidate.joinpath("answers.json").read_bytes()
            profile = json.loads(profile_bytes)
            answers = json.loads(answers_bytes)
            manifest_bytes = args.candidate.joinpath("capture-manifest.json").read_bytes()
            manifest = json.loads(manifest_bytes)
            if manifest["target"]["id"] != target.id:
                raise ValueError("candidate target mismatch")
            capture_id = manifest["capture_id"]
            if not isinstance(capture_id, str) or not capture_id:
                raise ValueError("invalid capture ID")
        except (OSError, ValueError, json.JSONDecodeError, KeyError, TypeError):
            _emit("REJECTED", target.id, "Candidate identity, profile or answers could not be validated.")
            return 2
        evidence = NativeCapture.validate_acceptance(
            target,
            profile=profile,
            answers=answers,
            capture_id=capture_id,
            profile_sha256=hashlib.sha256(profile_bytes).hexdigest(),
            answers_sha256=hashlib.sha256(answers_bytes).hexdigest(),
            manifest_sha256=hashlib.sha256(manifest_bytes).hexdigest(),
        )
        args.output.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary = tempfile.mkstemp(dir=args.output.parent, prefix=".native-evidence-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(evidence, handle, sort_keys=True)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, args.output)
        except BaseException:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise
        passed = evidence["native_acceptance"] == "PASS" and evidence["negative_control"] == "PASS"
        _emit("PASS" if passed else "FAILED", target.id, "Native candidate acceptance completed.")
        return 0 if passed else 1

    if not args.live:
        # Registry authorization and native importability are not consent to
        # launch a browser.  Keep the default fail-closed and side-effect free.
        result = NativeCapture().capture_result()
        _emit(result.status.value, target.id, result.reason)
        return 4

    if args.output is None:
        _emit("REJECTED", target.id, "Live capture requires an explicit candidate output directory.")
        return 2
    result = NativeCapture.capture_live(
        target,
        driver_factory=create_playwright_driver,
        proxy=create_native_capture_proxy(target, base_profile=args.base_profile),
        base_profile=args.base_profile,
    )
    if result.status is NativeCapabilityStatus.CAPTURED:
        try:
            NativeCapture.write_artifacts(result, args.output)
        except (OSError, ValueError):
            _emit("FAILED", target.id, "Validated candidate output could not be written.")
            return 1
    _emit(result.status.value, target.id, result.reason)
    return 0 if result.status is NativeCapabilityStatus.CAPTURED else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
