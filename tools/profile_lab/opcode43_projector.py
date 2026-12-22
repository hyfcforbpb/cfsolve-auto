"""Project a raw ``chrome-state.json`` capture into the ``opcode43-snapshot.json``
shape consumed by ``examples/native_replay.rs``.

Maintenance-only. The raw capture (``cdp_state.py`` output) contains the live
program bytes and key-register scalars; the projected snapshot carries the same
secret program bytes and therefore must stay runner-local. This module performs
a pure, deterministic projection with no network, no browser, and no native
code so it can be unit-tested offline against synthetic inputs.

Snapshot shape required by ``native_replay.rs``::

    {
      "artifact": {
        "sha256": <hex>,
        "program_decoded_bytes": <int>,
        "program_fnv1a64": <16-hex-digit FNV-1a64 of the decoded program>
      },
      "program_table_base64": <base64 of the decoded VM program>,
      "gbb_entry": {"pab_initial": <int entry key>, "qab": <optional cells metadata>},
      "first_opcode": <int>
    }

The projector base64-decodes the captured program locally, validates that the
decoded byte length matches the capture's declared ``tableLen``, and computes
the FNV-1a64 fingerprint over the decoded bytes (offset basis
``0xcbf29ce484222325``, prime ``0x100000001b3``, wrapping 64-bit). The
fingerprint is emitted as a 16-hex-digit string, matching the
``format!("{:016x}", ..)`` representation ``native_replay.rs`` produces and the
``deserialize_fnv1a64`` reader accepts. A length or decode mismatch raises
``ProjectionError`` so a corrupt capture is surfaced, never hidden.

The optional ``first_dispatch`` field is carried through when present so the
verdict tool can confirm Chrome dispatched through ``pi``.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path
from typing import Any

# FNV-1a 64-bit constants (must match native_replay.rs fnv1a64).
FNV1A64_OFFSET = 0xCBF29CE484222325
FNV1A64_PRIME = 0x100000001B3
U64_MASK = 0xFFFFFFFFFFFFFFFF


class ProjectionError(ValueError):
    """A required field is missing or has the wrong shape in the raw capture."""


def fnv1a64(data: bytes) -> int:
    """FNV-1a 64-bit hash, wrapping 64-bit arithmetic (matches native_replay.rs)."""
    h = FNV1A64_OFFSET
    for byte in data:
        h = ((h ^ byte) * FNV1A64_PRIME) & U64_MASK
    return h


def _require(mapping: Any, key: str, path: str) -> Any:
    if not isinstance(mapping, dict) or key not in mapping:
        raise ProjectionError(f"missing {path}.{key}")
    return mapping[key]


def project(raw: dict[str, Any], *, source_sha256: str) -> dict[str, Any]:
    """Build the ``opcode43`` snapshot from a raw ``chrome-state.json`` mapping.

    ``source_sha256`` is the SHA-256 of the exact decoded script that
    ``native_replay.rs`` will read; the caller computes it so this function
    stays pure and the hash is guaranteed to cover the native input file.
    """
    state = _require(raw, "state", "root")
    if state is None:
        raise ProjectionError("state is null; capture did not observe the VM")

    # program bytes: the first pi entry's table (40,877 bytes for BuyTea).
    pi_entry = _require(state, "piEntry", "state")
    table_bytes = _require(pi_entry, "tableBytes", "state.piEntry")
    program_b64 = _require(table_bytes, "base64", "state.piEntry.tableBytes")
    if not isinstance(program_b64, str) or not program_b64:
        raise ProjectionError("state.piEntry.tableBytes.base64 is empty")
    decoded_len = _require(pi_entry, "tableLen", "state.piEntry")
    if not isinstance(decoded_len, int) or decoded_len <= 0:
        raise ProjectionError("state.piEntry.tableLen must be a positive int")

    # Decode locally and validate the declared length matches the real bytes,
    # then fingerprint the decoded program. A mismatch is surfaced, not hidden.
    try:
        program = base64.b64decode(program_b64, validate=True)
    except Exception as exc:  # noqa: BLE001 - normalize to ProjectionError
        raise ProjectionError(f"state.piEntry.tableBytes.base64 is not valid base64: {exc}") from exc
    if len(program) != decoded_len:
        raise ProjectionError(
            f"decoded program length {len(program)} != declared tableLen {decoded_len}"
        )
    program_fingerprint = fnv1a64(program)

    # gbb(hbb, oab, pab, qab, rab): pab is the dispatch key (0 in the
    # saved snapshot); qab is the cells argument (218), retained only as metadata.
    gbb = _require(state, "gbb", "state")
    if not isinstance(gbb, list) or not gbb:
        raise ProjectionError("state.gbb must be a non-empty list")
    pab_initial = _require(gbb[0], "pab", "state.gbb[0]")
    if type(pab_initial) is not int:
        raise ProjectionError("state.gbb[0].pab must be an int")
    gbb_entry: dict[str, int] = {"pab_initial": pab_initial}
    qab = gbb[0].get("qab")
    if qab is not None:
        if type(qab) is not int:
            raise ProjectionError("state.gbb[0].qab must be an int when present")
        gbb_entry["qab"] = qab

    # first opcode + dispatch: the first pi dispatch record.
    pi_dispatch = _require(state, "piDispatch", "state")
    if pi_dispatch is None:
        raise ProjectionError("state.piDispatch is null; no pi dispatch observed")
    first_opcode = _require(pi_dispatch, "opcode", "state.piDispatch")
    if not isinstance(first_opcode, int):
        raise ProjectionError("state.piDispatch.opcode must be an int")

    snapshot: dict[str, Any] = {
        "artifact": {
            "sha256": source_sha256,
            "program_decoded_bytes": decoded_len,
            "program_fnv1a64": f"{program_fingerprint:016x}",
        },
        "program_table_base64": program_b64,
        "gbb_entry": gbb_entry,
        "first_opcode": first_opcode,
        "first_dispatch": "pi",
    }
    return snapshot


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("raw_state", type=Path, help="raw chrome-state.json from cdp_state.py")
    parser.add_argument("decoded_script", type=Path, help="exact decoded script native_replay will read")
    parser.add_argument("--output", "-o", type=Path, required=True, help="opcode43-snapshot.json to write")
    args = parser.parse_args()

    raw = json.loads(args.raw_state.read_text(encoding="utf-8"))
    snapshot = project(raw, source_sha256=sha256_file(args.decoded_script))
    args.output.write_text(json.dumps(snapshot, indent=2), encoding="utf-8")
    # Bounded console summary only; never echo the program base64.
    print(json.dumps({
        "output": str(args.output),
        "program_decoded_bytes": snapshot["artifact"]["program_decoded_bytes"],
        "program_fnv1a64": snapshot["artifact"]["program_fnv1a64"],
        "entry_key": snapshot["gbb_entry"]["pab_initial"],
        "first_opcode": snapshot["first_opcode"],
        "first_dispatch": snapshot["first_dispatch"],
        "source_sha256": snapshot["artifact"]["sha256"],
    }))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
