"""Strictly convert a corrected cdp_hybrid_v3 snapshot for native replay.

The capture owns discovery of the real GBB entry and dispatch opcode. This
module only validates the captured typed-array program bytes and scalar fields,
then emits the shape consumed by ``examples/native_replay.rs``. It never
reconstructs state from string tokens or invents dispatch-table metadata.
"""
from __future__ import annotations

import argparse
import base64
import json
from pathlib import Path
from typing import Any

from .opcode43_projector import fnv1a64, sha256_file


class HybridProjectionError(ValueError):
    """The corrected hybrid snapshot cannot be represented by native replay."""


def _field(snapshot: Any, name: str) -> Any:
    if isinstance(snapshot, dict):
        if name not in snapshot:
            raise HybridProjectionError(f"missing {name}")
        return snapshot[name]
    value = getattr(snapshot, name, None)
    if value is None:
        raise HybridProjectionError(f"missing {name}")
    return value


def _optional_field(snapshot: Any, name: str) -> Any:
    if isinstance(snapshot, dict):
        return snapshot.get(name)
    return getattr(snapshot, name, None)


def _byte(value: Any, name: str) -> int:
    if type(value) is not int or not 0 <= value <= 255:
        raise HybridProjectionError(f"{name} must be an integer in 0..255")
    return value


def project(snapshot: Any, *, source_sha256: str) -> dict[str, Any]:
    """Convert corrected hybrid output without fallback or inferred metadata."""
    program_b64 = _field(snapshot, "program_bytes_base64")
    if not isinstance(program_b64, str) or not program_b64:
        raise HybridProjectionError("typed-array program base64 must be non-empty")
    try:
        program = base64.b64decode(program_b64, validate=True)
    except Exception as exc:  # noqa: BLE001 - normalize malformed captures
        raise HybridProjectionError(f"program base64 is invalid: {exc}") from exc

    program_length = _field(snapshot, "program_length")
    if type(program_length) is not int or program_length <= 0:
        raise HybridProjectionError("program length must be a positive integer")
    if len(program) != program_length:
        raise HybridProjectionError(
            f"decoded program length {len(program)} != declared length {program_length}"
        )
    if not any(program):
        raise HybridProjectionError("typed-array program must not be all zero")

    pab_initial = _byte(_field(snapshot, "pab_initial"), "pab_initial")
    qab = _optional_field(snapshot, "qab")
    if qab is None:
        # Corrected hybrid captures historically called the cells argument
        # numeric_key. Preserve it as metadata, never as the native entry key.
        qab = _optional_field(snapshot, "numeric_key")
    opcode = _byte(_field(snapshot, "opcode"), "opcode")
    gbb_entry: dict[str, int] = {"pab_initial": pab_initial}
    if qab is not None:
        gbb_entry["qab"] = _byte(qab, "qab")
    return {
        "artifact": {
            "sha256": source_sha256,
            "program_decoded_bytes": program_length,
            "program_fnv1a64": f"{fnv1a64(program):016x}",
        },
        "program_table_base64": program_b64,
        "gbb_entry": gbb_entry,
        "first_opcode": opcode,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("corrected_snapshot", type=Path)
    parser.add_argument("decoded_script", type=Path)
    parser.add_argument("--output", "-o", type=Path, required=True)
    args = parser.parse_args()

    corrected = json.loads(args.corrected_snapshot.read_text(encoding="utf-8"))
    snapshot = project(corrected, source_sha256=sha256_file(args.decoded_script))
    args.output.write_text(json.dumps(snapshot, indent=2), encoding="utf-8")
    print(json.dumps({
        "output": str(args.output),
        "program_decoded_bytes": snapshot["artifact"]["program_decoded_bytes"],
        "program_fnv1a64": snapshot["artifact"]["program_fnv1a64"],
        "entry_key": snapshot["gbb_entry"]["pab_initial"],
        "first_opcode": snapshot["first_opcode"],
        "source_sha256": snapshot["artifact"]["sha256"],
    }))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
