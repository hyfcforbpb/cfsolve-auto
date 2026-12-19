"""Compare a native replay result against the Chrome opcode43 oracle.

Maintenance-only, offline, pure. Reads two runner-local JSON files:

* the native result written by ``examples/native_replay.rs`` — either a
  ``ReplaySummary`` (success) or a ``FailureSummary`` (the process exited
  non-zero and printed the failure object); and
* the ``opcode43-snapshot.json`` Chrome oracle (the projector output).

Emits exactly one verdict line on stdout and writes a bounded JSON summary.
No program bytes, base64, source text, or raw error strings are included in
the summary — only numeric fields, booleans, and fixed stage labels.

Verdicts:

* ``MATCH``                — native entry key and first opcode both agree with Chrome.
* ``ENTRY_DIVERGENCE``     — native entry key differs from the snapshot's ``gbb_entry.qab``.
* ``OPCODE_DIVERGENCE``    — entry key agrees but the first native opcode differs.
* ``NATIVE_FAILURE:<stage>`` — native replay stopped at a fixed stage. Artifact
  integrity stages (``source_hash``, ``program_decode``, ``program_length``,
  ``program_fingerprint``) are reported verbatim so a hash/FNV mismatch is
  surfaced, never hidden.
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


def _is_failure(result: dict[str, Any]) -> bool:
    # FailureSummary has a "stage" key; ReplaySummary does not.
    return "stage" in result


def verdict(native_result: dict[str, Any], snapshot: dict[str, Any]) -> dict[str, Any]:
    """Return a bounded comparison summary with a single ``verdict`` field."""
    expected_opcode = snapshot.get("first_opcode")
    expected_entry_key = (snapshot.get("gbb_entry") or {}).get("qab")
    first_dispatch = snapshot.get("first_dispatch")

    base: dict[str, Any] = {
        "expected_first_opcode": expected_opcode,
        "expected_entry_key": expected_entry_key,
        "first_dispatch": first_dispatch,
    }

    if _is_failure(native_result):
        stage = native_result.get("stage", "unknown")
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

    # Success path: ReplaySummary.
    entry_key = native_result.get("entry_key")
    entry_pc = native_result.get("entry_pc")
    instructions = native_result.get("instructions") or []
    first = instructions[0] if instructions else {}
    native_opcode = first.get("opcode")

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
