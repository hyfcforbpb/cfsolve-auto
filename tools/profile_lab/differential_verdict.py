"""Compare a native replay result against the Chrome opcode43 oracle.

Maintenance-only, offline, pure. Reads two runner-local JSON files:

* the native result written by ``examples/native_replay.rs`` — either a
  ``ReplaySummary`` (success) or a ``FailureSummary`` (the process exited
  non-zero and printed the failure object); and
* the ``opcode43-snapshot.json`` Chrome oracle (the projector output),
  optionally extended with a ``payload`` section from ``payload_projector.py``.

Emits exactly one verdict line on stdout and writes a bounded JSON summary.
No program bytes, base64, source text, or raw error strings are included in
the summary — only numeric fields, booleans, and fixed stage labels.

Both inputs are validated before any comparison. A structurally malformed
input never yields ``MATCH``:

* ``SNAPSHOT_INVALID``   — the snapshot is missing a valid ``first_opcode`` int
  or ``gbb_entry.pab_initial`` int, or the payload section has the wrong schema.
  ``gbb_entry.qab`` is optional cells metadata and is never the entry key.
* ``NATIVE_INVALID``     — the native result is neither a well-formed
  ``FailureSummary`` (a non-empty string ``stage``) nor a well-formed
  ``ReplaySummary`` (int ``entry_pc``/``entry_key`` and a non-empty
  ``instructions`` list whose first element has int ``opcode``/``pc``/``key``),
  or the payload section is malformed.

Verdicts:

* ``MATCH``                — legacy VM-only evidence: native entry key and first
  opcode agree, with no payload contract on either side.
* ``ENTRY_DIVERGENCE``     — native entry key differs from ``gbb_entry.pab_initial``.
* ``OPCODE_DIVERGENCE``    — entry key agrees but the first native opcode differs.
* ``PAYLOAD_MATCH``        — entry+opcode match and complete payload field shapes agree.
* ``PAYLOAD_DIVERGENCE:<field-index>`` — first payload field mismatch at ``field-index``.
* ``PAYLOAD_COUNT_DIVERGENCE`` — payload field counts differ.
* ``PAYLOAD_MISSING``      — one side has payload evidence, the other does not,
  or native extraction explicitly returned ``missing``.
* ``PAYLOAD_EXTRACTION_FAILED`` — native extraction returned ``failed``; VM
  entry/opcode agreement is not full native payload clearance.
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
from tools.profile_lab.payload_projector import VALID_SOURCES, VALID_TYPES

MAX_PAYLOAD_FIELDS = 64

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
    if not isinstance(gbb, dict) or not _is_int(gbb.get("pab_initial")):
        return "snapshot.gbb_entry.pab_initial must be an int"
    # Validate optional payload section.
    payload = snapshot.get("payload")
    if payload is not None:
        problem = _payload_snapshot_problem(payload)
        if problem is not None:
            return problem
    return None


def _payload_snapshot_problem(payload: Any) -> str | None:
    """Validate the Chrome payload snapshot section."""
    if not isinstance(payload, dict):
        return "payload must be an object"
    if payload.get("schema") != "payload-snapshot-v1":
        return "payload.schema must be payload-snapshot-v1"
    if not _is_int(payload.get("field_count")) or not 0 <= payload["field_count"] <= MAX_PAYLOAD_FIELDS:
        return f"payload.field_count must be an int in 0..={MAX_PAYLOAD_FIELDS}"
    fields = payload.get("fields")
    if not isinstance(fields, list):
        return "payload.fields must be a list"
    if len(fields) != payload["field_count"]:
        return "payload.fields length must equal field_count"
    for i, f in enumerate(fields):
        if not isinstance(f, dict):
            return f"payload.fields[{i}] must be an object"
        if set(f) != {"index", "type", "source"}:
            return f"payload.fields[{i}] must contain only index/type/source"
        if not _is_int(f.get("index")) or f["index"] != i:
            return f"payload.fields[{i}].index must be {i}"
        if f.get("type") not in VALID_TYPES:
            return f"payload.fields[{i}].type is not allowed"
        if not isinstance(f.get("type"), str):
            return f"payload.fields[{i}].type must be a string"
        if f.get("source") not in VALID_SOURCES:
            return f"payload.fields[{i}].source is not allowed"
        if not isinstance(f.get("source"), str):
            return f"payload.fields[{i}].source must be a string"
    return None


def _payload_native_problem(payload: Any) -> str | None:
    """Validate the native payload section."""
    if not isinstance(payload, dict):
        return "native payload must be an object"
    status = payload.get("status")
    if not isinstance(status, str) or status not in {"ok", "missing", "failed"}:
        return "native payload.status must be ok, missing, or failed"
    if not _is_int(payload.get("field_count")) or not 0 <= payload["field_count"] <= MAX_PAYLOAD_FIELDS:
        return f"native payload.field_count must be an int in 0..={MAX_PAYLOAD_FIELDS}"
    fields = payload.get("fields")
    if not isinstance(fields, list):
        return "native payload.fields must be a list"
    if len(fields) != payload["field_count"]:
        return "native payload.fields length must equal field_count"
    if status == "ok" and payload["field_count"] == 0:
        return "native ok payload must contain fields"
    if status != "ok" and payload["field_count"] != 0:
        return "native missing/failed payload cannot contain fields"
    for i, f in enumerate(fields):
        if not isinstance(f, dict):
            return f"native payload.fields[{i}] must be an object"
        if set(f) != {"index", "type", "source"}:
            return f"native payload.fields[{i}] must contain only index/type/source"
        if not _is_int(f.get("index")) or f["index"] != i:
            return f"native payload.fields[{i}].index must be {i}"
        if f.get("type") not in VALID_TYPES:
            return f"native payload.fields[{i}].type is not allowed"
        if not isinstance(f.get("type"), str):
            return f"native payload.fields[{i}].type must be a string"
        if f.get("source") not in VALID_SOURCES:
            return f"native payload.fields[{i}].source is not allowed"
        if not isinstance(f.get("source"), str):
            return f"native payload.fields[{i}].source must be a string"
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
    # Validate the payload contract before any prefix/fallback early return.
    payload = result.get("payload")
    if payload is not None:
        problem = _payload_native_problem(payload)
        if problem is not None:
            return problem
    instructions = result.get("instructions")
    if not isinstance(instructions, list):
        return "instructions must be a list"
    if not instructions:
        if "prefix" not in result:
            return "instructions must be a non-empty list"
        prefix = result["prefix"]
        if not isinstance(prefix, dict) or prefix.get("status") != "fallback_failure" \
                or prefix.get("matched") != 0:
            return "empty instructions require prefix fallback_failure"
        return _prefix_problem(prefix, 0)
    first = instructions[0]
    if not isinstance(first, dict):
        return "instructions[0] must be an object"
    for field in ("opcode", "pc", "key"):
        if not _is_int(first.get(field)):
            return f"instructions[0].{field} must be an int"
    if "prefix" in result:
        return _prefix_problem(result["prefix"], len(instructions))
    return None


def _prefix_problem(prefix: Any, instruction_count: int) -> str | None:
    if not isinstance(prefix, dict):
        return "prefix must be an object"
    if prefix.get("schema") != "specialized-replay-result-v1":
        return "prefix.schema must be specialized-replay-result-v1"
    status = prefix.get("status")
    if status not in {"full_match", "fallback", "fallback_failure"}:
        return "prefix.status is invalid"
    matched, total = prefix.get("matched"), prefix.get("total")
    if not _is_int(matched) or not _is_int(total) or not 0 <= matched <= total:
        return "prefix matched/total must be ordered nonnegative ints"
    if total == 0 or matched > instruction_count:
        return "prefix counts are inconsistent with top-level instructions"
    fallback = prefix.get("fallback")
    if status == "full_match":
        if matched != total or total != instruction_count or fallback is not None:
            return "full prefix match requires all instructions and no fallback"
        return None
    if matched >= total or not isinstance(fallback, dict):
        return "prefix fallback requires a partial match and fallback object"
    reason = fallback.get("reason")
    if reason not in {
        "prefix_guard", "prefix_instruction", "prefix_opcode",
        "prefix_branch", "prefix_continuation",
    }:
        return "prefix fallback reason is invalid"
    if not _is_int(fallback.get("step_seq")) or not 0 <= fallback["step_seq"] < total:
        return "prefix fallback step_seq is invalid"
    failure = fallback.get("failure")
    if status == "fallback_failure":
        if not isinstance(failure, dict) or not isinstance(failure.get("stage"), str) \
                or not failure["stage"]:
            return "fallback failure requires a fixed stage"
    elif failure is not None:
        return "successful fallback must not contain a failure"
    return None


def verdict(native_result: dict[str, Any], snapshot: dict[str, Any]) -> dict[str, Any]:
    """Return a bounded comparison summary with a single ``verdict`` field."""
    # Validate the snapshot first; a malformed oracle cannot ground a match.
    snapshot_problem = _snapshot_problem(snapshot)
    if snapshot_problem is not None:
        return {"verdict": "SNAPSHOT_INVALID", "reason": snapshot_problem}

    expected_opcode = snapshot["first_opcode"]
    expected_entry_key = snapshot["gbb_entry"]["pab_initial"]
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
    first = native_result["instructions"][0] if native_result["instructions"] else None
    native_opcode = first["opcode"] if first is not None else None

    base.update({
        "entry_pc": entry_pc,
        "entry_key": entry_key,
        "native_first_opcode": native_opcode,
        "decoded_instructions": native_result.get("decoded_instructions"),
        "program_bytes": native_result.get("program_bytes"),
        "program_fnv1a64": native_result.get("program_fnv1a64"),
        "source_sha256": native_result.get("source_sha256"),
    })
    native_payload = native_result.get("payload")
    if native_payload is not None:
        base.update({
            "payload_native_status": native_payload["status"],
            "payload_native_count": native_payload["field_count"],
        })

    if "prefix" in native_result:
        prefix = native_result["prefix"]
        base.update({
            "prefix_status": prefix["status"],
            "prefix_matched": prefix["matched"],
            "prefix_total": prefix["total"],
        })
        if prefix["status"] == "fallback":
            fallback = prefix["fallback"]
            base.update({
                "verdict": f"PREFIX_FALLBACK:{fallback['reason']}",
                "prefix_step_seq": fallback["step_seq"],
                "prefix_fallback_reason": fallback["reason"],
            })
            return base
        if prefix["status"] == "fallback_failure":
            fallback = prefix["fallback"]
            stage = fallback["failure"]["stage"]
            base.update({
                "verdict": f"PREFIX_FALLBACK_FAILURE:{stage}",
                "prefix_step_seq": fallback["step_seq"],
                "prefix_fallback_reason": fallback["reason"],
                "stage": stage,
            })
            return base

    if entry_key != expected_entry_key:
        base["verdict"] = "ENTRY_DIVERGENCE"
    elif native_opcode != expected_opcode:
        base["verdict"] = "OPCODE_DIVERGENCE"
    else:
        # Entry+opcode match. Check payload if present on either side.
        chrome_payload = snapshot.get("payload")
        native_status = native_payload["status"] if native_payload is not None else None
        if native_status == "failed":
            base["verdict"] = "PAYLOAD_EXTRACTION_FAILED"
        elif native_status == "missing":
            base["verdict"] = "PAYLOAD_MISSING"
            base["payload_missing_side"] = "native"
        elif chrome_payload is None and native_payload is None:
            base["verdict"] = "MATCH"
        elif chrome_payload is None:
            base["verdict"] = "PAYLOAD_MISSING"
            base["payload_missing_side"] = "chrome"
        elif native_payload is None:
            base["verdict"] = "PAYLOAD_MISSING"
            base["payload_missing_side"] = "native"
        else:
            base.update(_compare_payloads(chrome_payload, native_payload))
    return base


def _compare_payloads(chrome: dict[str, Any], native: dict[str, Any]) -> dict[str, Any]:
    """Compare two payload sections and return the verdict fields."""
    chrome_count = chrome["field_count"]
    native_count = native["field_count"]
    result: dict[str, Any] = {
        "payload_chrome_count": chrome_count,
        "payload_native_count": native_count,
    }

    if chrome_count != native_count:
        result["verdict"] = "PAYLOAD_COUNT_DIVERGENCE"
        return result

    # Compare field-by-field in order.
    chrome_fields = chrome["fields"]
    native_fields = native["fields"]
    for i in range(chrome_count):
        cf = chrome_fields[i]
        nf = native_fields[i]
        if cf["type"] != nf["type"]:
            result.update({
                "verdict": f"PAYLOAD_DIVERGENCE:{i}",
                "payload_divergence_field": i,
                "payload_divergence_reason": "type",
                "payload_chrome_type": cf["type"],
                "payload_native_type": nf["type"],
            })
            return result
        if cf["source"] != nf["source"] and cf["source"] != "unknown" and nf["source"] != "unknown":
            result.update({
                "verdict": f"PAYLOAD_DIVERGENCE:{i}",
                "payload_divergence_field": i,
                "payload_divergence_reason": "source",
                "payload_chrome_source": cf["source"],
                "payload_native_source": nf["source"],
            })
            return result

    result["verdict"] = "PAYLOAD_MATCH"
    result["payload_field_count"] = chrome_count
    result["payload_field_types"] = [f["type"] for f in chrome_fields]
    return result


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
