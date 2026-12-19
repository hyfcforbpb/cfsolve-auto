"""Compare a native replay result against the Chrome opcode43 oracle.

Maintenance-only, offline, pure. Reads two runner-local JSON files:

* the native result written by ``examples/native_replay.rs`` — either a
  ``ReplaySummary`` (success) or a ``FailureSummary`` (the process exited
  non-zero and printed the failure object); and
* the ``opcode43-snapshot.json`` Chrome oracle (the projector output).

Emits exactly one verdict line on stdout and writes a bounded JSON summary.
No program bytes, base64, source text, or raw error strings are included in
the summary — only numeric fields, booleans, and fixed stage labels.

Both inputs are validated before any comparison. A structurally malformed
input never yields ``MATCH``:

* ``SNAPSHOT_INVALID``   — the snapshot is missing a valid ``first_opcode`` int
  or ``gbb_entry.qab`` int.
* ``NATIVE_INVALID``     — the native result is neither a well-formed
  ``FailureSummary`` (a non-empty string ``stage``) nor a well-formed
  ``ReplaySummary`` (int ``entry_pc``/``entry_key`` and a non-empty
  ``instructions`` list whose first element has int ``opcode``/``pc``/``key``).

Verdicts:

* ``MATCH``                — native entry key and first opcode both agree with Chrome.
* ``ENTRY_DIVERGENCE``     — native entry key differs from the snapshot's ``gbb_entry.qab``.
* ``OPCODE_DIVERGENCE``    — entry key agrees but the first native opcode differs.
* ``NATIVE_FAILURE:<stage>`` — native replay stopped at a fixed stage. Artifact
  integrity stages (``source_hash``, ``program_decode``, ``program_length``,
  ``program_fingerprint``) are reported verbatim so a hash/FNV mismatch is
  surfaced, never hidden.
* ``SNAPSHOT_INVALID`` / ``NATIVE_INVALID`` — malformed input; never a match.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

# Stages that indicate an artifact-integrity problem rather than a VM boundary.
INTEGRITY_STAGES = frozenset({
    "source_hash",
    "program_decode",
    "program_length",
    "program_fingerprint",
})


def _is_int(value: Any) -> bool:
    # bool is a subclass of int; exclude it so True/False are not valid PCs/keys.
    return isinstance(value, int) and not isinstance(value, bool)


def _is_failure(result: dict[str, Any]) -> bool:
    # FailureSummary has a "stage" key; ReplaySummary does not.
    return "stage" in result


def _snapshot_problem(snapshot: dict[str, Any]) -> str | None:
    if not isinstance(snapshot, dict):
        return "snapshot is not an object"
    if not _is_int(snapshot.get("first_opcode")):
        return "snapshot.first_opcode must be an int"
    gbb = snapshot.get("gbb_entry")
    if not isinstance(gbb, dict) or not _is_int(gbb.get("qab")):
        return "snapshot.gbb_entry.qab must be an int"
    return None


def _native_problem(result: dict[str, Any]) -> str | None:
    if not isinstance(result, dict):
        return "native result is not an object"
    if _is_failure(result):
        stage = result.get("stage")
        if not isinstance(stage, str) or not stage:
            return "failure stage must be a non-empty string"
        return None
    # ReplaySummary shape.
    if not _is_int(result.get("entry_pc")):
        return "entry_pc must be an int"
    if not _is_int(result.get("entry_key")):
        return "entry_key must be an int"
    instructions = result.get("instructions")
    if not isinstance(instructions, list) or not instructions:
        return "instructions must be a non-empty list"
    first = instructions[0]
    if not isinstance(first, dict):
        return "instructions[0] must be an object"
    for field in ("opcode", "pc", "key"):
        if not _is_int(first.get(field)):
            return f"instructions[0].{field} must be an int"
    return None


def verdict(native_result: dict[str, Any], snapshot: dict[str, Any]) -> dict[str, Any]:
    """Return a bounded comparison summary with a single ``verdict`` field."""
    # Validate the snapshot first; a malformed oracle cannot ground a match.
    snapshot_problem = _snapshot_problem(snapshot)
    if snapshot_problem is not None:
        return {"verdict": "SNAPSHOT_INVALID", "reason": snapshot_problem}

    expected_opcode = snapshot["first_opcode"]
    expected_entry_key = snapshot["gbb_entry"]["qab"]
    first_dispatch = snapshot.get("first_dispatch")

    base: dict[str, Any] = {
        "expected_first_opcode": expected_opcode,
        "expected_entry_key": expected_entry_key,
        "first_dispatch": first_dispatch,
    }

    # Validate the native result before interpreting it.
    native_problem = _native_problem(native_result)
    if native_problem is not None:
        base.update({"verdict": "NATIVE_INVALID", "reason": native_problem})
        return base

    if _is_failure(native_result):
        stage = native_result["stage"]
        base.update({
            "verdict": f"NATIVE_FAILURE:{stage}",
            "stage": stage,
            "integrity_failure": stage in INTEGRITY_STAGES,
            "pc": native_result.get("pc"),
            "key": native_result.get("key"),
            "cause": native_result.get("cause"),
            "opcode": native_result.get("opcode"),
        })
        return base

    # Success path: validated ReplaySummary.
    entry_key = native_result["entry_key"]
    entry_pc = native_result["entry_pc"]
    first = native_result["instructions"][0]
    native_opcode = first["opcode"]

    base.update({
        "entry_pc": entry_pc,
        "entry_key": entry_key,
        "native_first_opcode": native_opcode,
        "decoded_instructions": native_result.get("decoded_instructions"),
        "program_bytes": native_result.get("program_bytes"),
        "program_fnv1a64": native_result.get("program_fnv1a64"),
        "source_sha256": native_result.get("source_sha256"),
    })

    if entry_key != expected_entry_key:
        base["verdict"] = "ENTRY_DIVERGENCE"
    elif native_opcode != expected_opcode:
        base["verdict"] = "OPCODE_DIVERGENCE"
    else:
        base["verdict"] = "MATCH"
    return base


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native_result", type=Path, help="native-replay-result.json (success or failure)")
    parser.add_argument("snapshot", type=Path, help="opcode43-snapshot.json Chrome oracle")
    parser.add_argument("--summary", "-s", type=Path, help="optional bounded JSON summary to write")
    args = parser.parse_args()

    native_result = json.loads(args.native_result.read_text(encoding="utf-8"))
    snapshot = json.loads(args.snapshot.read_text(encoding="utf-8"))
    summary = verdict(native_result, snapshot)

    if args.summary:
        args.summary.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    # Single verdict line for the CI step summary / logs.
    print(summary["verdict"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
