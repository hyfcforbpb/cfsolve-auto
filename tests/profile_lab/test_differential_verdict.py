from __future__ import annotations

from tools.profile_lab import differential_verdict as dv

SNAPSHOT = {
    "artifact": {"sha256": "ab" * 32, "program_decoded_bytes": 40877},
    "program_table_base64": "AAAA",
    "gbb_entry": {"pab_initial": 0, "qab": 218},
    "first_opcode": 43,
    "first_dispatch": "pi",
}


def _success(entry_key: int = 0, opcode: int = 43) -> dict:
    return {
        "source_sha256": "ab" * 32,
        "program_bytes": 40877,
        "program_fnv1a64": "97aa8bacfe79b20e",
        "entry_pc": 12345,
        "entry_key": entry_key,
        "entry_key_matches_snapshot": entry_key == 0,
        "expected_first_opcode": 43,
        "requested_instructions": 1,
        "decoded_instructions": 1,
        "instructions": [
            {
                "index": 0,
                "pc": 12345,
                "key": entry_key,
                "opcode": opcode,
                "opcode_matches_chrome": opcode == 43,
                "path_count": 1,
                "paths": [
                    {"index": 0, "conditions": 0, "effects": 2, "exit": "next", "pc": 12400, "key": 7}
                ],
            }
        ],
    }


def test_match() -> None:
    summary = dv.verdict(_success(), SNAPSHOT)
    assert summary["verdict"] == "MATCH"
    assert summary["native_first_opcode"] == 43
    assert summary["entry_key"] == 0
    assert summary["first_dispatch"] == "pi"


def test_entry_divergence() -> None:
    summary = dv.verdict(_success(entry_key=218), SNAPSHOT)
    assert summary["verdict"] == "ENTRY_DIVERGENCE"
    assert summary["entry_key"] == 218
    assert summary["expected_entry_key"] == 0


def test_opcode_divergence() -> None:
    summary = dv.verdict(_success(opcode=17), SNAPSHOT)
    assert summary["verdict"] == "OPCODE_DIVERGENCE"
    assert summary["native_first_opcode"] == 17
    assert summary["expected_first_opcode"] == 43


def test_native_failure_instruction_stage() -> None:
    failure = {"stage": "instruction", "pc": 12345, "key": 218, "cause": "no_handler", "opcode": 200}
    summary = dv.verdict(failure, SNAPSHOT)
    assert summary["verdict"] == "NATIVE_FAILURE:instruction"
    assert summary["integrity_failure"] is False
    assert summary["cause"] == "no_handler"
    assert summary["opcode"] == 200


def test_source_hash_mismatch_is_surfaced_not_hidden() -> None:
    failure = {"stage": "source_hash", "pc": None, "key": None, "cause": None, "opcode": None}
    summary = dv.verdict(failure, SNAPSHOT)
    assert summary["verdict"] == "NATIVE_FAILURE:source_hash"
    assert summary["integrity_failure"] is True


def test_program_fingerprint_mismatch_is_surfaced_not_hidden() -> None:
    failure = {"stage": "program_fingerprint", "pc": None, "key": None, "cause": None, "opcode": None}
    summary = dv.verdict(failure, SNAPSHOT)
    assert summary["verdict"] == "NATIVE_FAILURE:program_fingerprint"
    assert summary["integrity_failure"] is True


def test_program_length_and_decode_are_integrity_failures() -> None:
    for stage in ("program_length", "program_decode"):
        summary = dv.verdict({"stage": stage}, SNAPSHOT)
        assert summary["verdict"] == f"NATIVE_FAILURE:{stage}"
        assert summary["integrity_failure"] is True


def test_summary_contains_no_program_or_source_text() -> None:
    import json

    summary = dv.verdict(_success(), SNAPSHOT)
    encoded = json.dumps(summary)
    # bounded summary must not echo the base64 program or any source text
    assert "AAAA" not in encoded
    assert SNAPSHOT["program_table_base64"] not in encoded


# --- malformed snapshot -> SNAPSHOT_INVALID, never MATCH ---


def test_snapshot_missing_first_opcode_is_invalid() -> None:
    bad = {k: v for k, v in SNAPSHOT.items() if k != "first_opcode"}
    summary = dv.verdict(_success(), bad)
    assert summary["verdict"] == "SNAPSHOT_INVALID"


def test_snapshot_non_int_first_opcode_is_invalid() -> None:
    bad = dict(SNAPSHOT, first_opcode="43")
    assert dv.verdict(_success(), bad)["verdict"] == "SNAPSHOT_INVALID"
    bad_bool = dict(SNAPSHOT, first_opcode=True)
    assert dv.verdict(_success(), bad_bool)["verdict"] == "SNAPSHOT_INVALID"


def test_snapshot_missing_or_invalid_pab_initial_is_invalid() -> None:
    bad = dict(SNAPSHOT, gbb_entry={})
    assert dv.verdict(_success(), bad)["verdict"] == "SNAPSHOT_INVALID"
    bad2 = dict(SNAPSHOT, gbb_entry=None)
    assert dv.verdict(_success(), bad2)["verdict"] == "SNAPSHOT_INVALID"
    bad3 = dict(SNAPSHOT, gbb_entry={"pab_initial": "0", "qab": 218})
    assert dv.verdict(_success(), bad3)["verdict"] == "SNAPSHOT_INVALID"
    legacy = dict(SNAPSHOT, gbb_entry={"qab": 0})
    assert dv.verdict(_success(), legacy)["verdict"] == "SNAPSHOT_INVALID"
    bad_bool = dict(SNAPSHOT, gbb_entry={"pab_initial": True, "qab": 218})
    assert dv.verdict(_success(), bad_bool)["verdict"] == "SNAPSHOT_INVALID"


def test_snapshot_qab_is_optional_metadata_not_the_entry_key() -> None:
    without_qab = dict(SNAPSHOT, gbb_entry={"pab_initial": 0})
    assert dv.verdict(_success(), without_qab)["verdict"] == "MATCH"
    different_cells = dict(SNAPSHOT, gbb_entry={"pab_initial": 0, "qab": 999})
    assert dv.verdict(_success(), different_cells)["verdict"] == "MATCH"


def test_snapshot_not_an_object_is_invalid() -> None:
    assert dv.verdict(_success(), [])["verdict"] == "SNAPSHOT_INVALID"


def test_malformed_snapshot_never_matches_even_with_perfect_native() -> None:
    # native agrees on every value, but a broken oracle must not ground a match
    bad = dict(SNAPSHOT, first_opcode=None)
    assert dv.verdict(_success(entry_key=0, opcode=43), bad)["verdict"] == "SNAPSHOT_INVALID"


# --- malformed native result -> NATIVE_INVALID, never MATCH ---


def test_native_missing_entry_key_is_invalid() -> None:
    bad = _success()
    del bad["entry_key"]
    assert dv.verdict(bad, SNAPSHOT)["verdict"] == "NATIVE_INVALID"


def test_native_non_int_entry_pc_is_invalid() -> None:
    bad = _success()
    bad["entry_pc"] = "12345"
    assert dv.verdict(bad, SNAPSHOT)["verdict"] == "NATIVE_INVALID"


def test_native_empty_instructions_is_invalid() -> None:
    bad = _success()
    bad["instructions"] = []
    assert dv.verdict(bad, SNAPSHOT)["verdict"] == "NATIVE_INVALID"


def test_native_missing_instructions_is_invalid() -> None:
    bad = _success()
    del bad["instructions"]
    assert dv.verdict(bad, SNAPSHOT)["verdict"] == "NATIVE_INVALID"


def test_native_first_instruction_non_int_opcode_is_invalid() -> None:
    bad = _success()
    bad["instructions"][0]["opcode"] = "43"
    assert dv.verdict(bad, SNAPSHOT)["verdict"] == "NATIVE_INVALID"


def test_native_first_instruction_missing_pc_key_is_invalid() -> None:
    for field in ("pc", "key"):
        bad = _success()
        del bad["instructions"][0][field]
        assert dv.verdict(bad, SNAPSHOT)["verdict"] == "NATIVE_INVALID", field


def test_native_bool_fields_are_not_valid_ints() -> None:
    bad = _success()
    bad["entry_key"] = True
    assert dv.verdict(bad, SNAPSHOT)["verdict"] == "NATIVE_INVALID"


def test_native_not_an_object_is_invalid() -> None:
    assert dv.verdict([], SNAPSHOT)["verdict"] == "NATIVE_INVALID"


def test_failure_stage_must_be_nonempty_string() -> None:
    for bad_stage in ("", None, 5, True):
        failure = {"stage": bad_stage, "pc": None, "key": None, "cause": None, "opcode": None}
        summary = dv.verdict(failure, SNAPSHOT)
        assert summary["verdict"] == "NATIVE_INVALID", repr(bad_stage)


def test_malformed_native_never_matches() -> None:
    bad = _success()
    bad["instructions"] = "not-a-list"
    assert dv.verdict(bad, SNAPSHOT)["verdict"] == "NATIVE_INVALID"


# --- versioned prefix metadata: preserve base schema, never hide fallback ---


def _prefix_result(prefix: dict) -> dict:
    result = _success()
    result["prefix"] = prefix
    return result


def _prefix_metadata(**changes) -> dict:
    metadata = {
        "schema": "specialized-replay-result-v1",
        "status": "full_match",
        "matched": 1,
        "total": 1,
        "fallback": None,
    }
    metadata.update(changes)
    return metadata


def test_prefix_full_match_uses_compatible_top_level_instructions() -> None:
    summary = dv.verdict(_prefix_result(_prefix_metadata()), SNAPSHOT)
    assert summary["verdict"] == "MATCH"
    assert summary["prefix_status"] == "full_match"
    assert summary["prefix_matched"] == 1
    assert summary["prefix_total"] == 1


def test_prefix_successful_fallback_is_not_match() -> None:
    metadata = _prefix_metadata(
        status="fallback",
        matched=0,
        fallback={"reason": "prefix_opcode", "step_seq": 0, "failure": None},
    )
    summary = dv.verdict(_prefix_result(metadata), SNAPSHOT)
    assert summary["verdict"] == "PREFIX_FALLBACK:prefix_opcode"
    assert summary["prefix_step_seq"] == 0
    assert summary["native_first_opcode"] == 43


def test_prefix_successful_fallback_after_partial_match_is_not_match() -> None:
    result = _success()
    result["instructions"].append({
        "index": 1, "pc": 12400, "key": 7, "opcode": 55,
        "path_count": 1, "paths": [],
    })
    result["decoded_instructions"] = 2
    result["prefix"] = _prefix_metadata(
        status="fallback", matched=1, total=2,
        fallback={"reason": "prefix_continuation", "step_seq": 1, "failure": None},
    )
    summary = dv.verdict(result, SNAPSHOT)
    assert summary["verdict"] == "PREFIX_FALLBACK:prefix_continuation"
    assert summary["prefix_matched"] == 1


def test_prefix_fallback_failure_is_not_match() -> None:
    metadata = _prefix_metadata(
        status="fallback_failure",
        matched=0,
        fallback={
            "reason": "prefix_instruction",
            "step_seq": 0,
            "failure": {"stage": "instruction", "cause": "undecoded"},
        },
    )
    summary = dv.verdict(_prefix_result(metadata), SNAPSHOT)
    assert summary["verdict"] == "PREFIX_FALLBACK_FAILURE:instruction"
    assert summary["prefix_fallback_reason"] == "prefix_instruction"


def test_prefix_fallback_failure_with_no_instructions_is_native_failure() -> None:
    result = _success()
    result["instructions"] = []
    result["decoded_instructions"] = 0
    result["prefix"] = _prefix_metadata(
        status="fallback_failure", matched=0, total=1,
        fallback={
            "reason": "prefix_instruction", "step_seq": 0,
            "failure": {"stage": "instruction", "cause": "undecoded"},
        },
    )
    summary = dv.verdict(result, SNAPSHOT)
    assert summary["verdict"] == "PREFIX_FALLBACK_FAILURE:instruction"
    assert summary["prefix_fallback_reason"] == "prefix_instruction"


def test_prefix_mismatch_cannot_match_even_with_matching_top_level() -> None:
    for status in ("mismatch", "failure", "fallback", "fallback_failure"):
        metadata = _prefix_metadata(status=status, matched=0)
        if status.startswith("fallback"):
            metadata["fallback"] = {"reason": "prefix_opcode", "step_seq": 0, "failure": None}
        assert dv.verdict(_prefix_result(metadata), SNAPSHOT)["verdict"] != "MATCH"


def test_malformed_nested_prefix_results_are_native_invalid() -> None:
    malformed = [
        None,
        {},
        _prefix_metadata(schema="specialized-replay-result-v2"),
        _prefix_metadata(status="unknown"),
        _prefix_metadata(matched=True),
        _prefix_metadata(total="1"),
        _prefix_metadata(matched=2),
        _prefix_metadata(status="fallback", fallback=None),
        _prefix_metadata(status="full_match", fallback={"reason": "prefix_opcode"}),
        _prefix_metadata(status="full_match", matched=0),
        _prefix_metadata(status="fallback", matched=1),
        _prefix_metadata(status="fallback_failure", matched=0, fallback={
            "reason": "prefix_instruction", "step_seq": 0, "failure": None,
        }),
        _prefix_metadata(status="fallback", matched=0, fallback={
            "reason": "prefix_opcode", "step_seq": 0,
            "failure": {"stage": "instruction"},
        }),
        _prefix_metadata(status="fallback", matched=0, fallback={
            "reason": "prefix_opcode", "step_seq": 1, "failure": None,
        }),
    ]
    for metadata in malformed:
        summary = dv.verdict(_prefix_result(metadata), SNAPSHOT)
        assert summary["verdict"] == "NATIVE_INVALID", metadata


def test_prefix_fallback_requires_numeric_step_and_known_reason() -> None:
    for reason, step in ((None, 0), ("prefix_opcode", "0"), ("prefix_opcode", True)):
        metadata = _prefix_metadata(
            status="fallback",
            matched=0,
            fallback={"reason": reason, "step_seq": step, "failure": None},
        )
        assert dv.verdict(_prefix_result(metadata), SNAPSHOT)["verdict"] == "NATIVE_INVALID"


# --- payload oracle: PAYLOAD_DIVERGENCE:<field-index> ---


def _payload_snapshot(fields: list[dict]) -> dict:
    """Build a Chrome payload-snapshot.json shape."""
    return {
        "schema": "payload-snapshot-v1",
        "field_count": len(fields),
        "fields": [
            {"index": i, "type": f["type"], "source": f.get("source", "unknown")}
            for i, f in enumerate(fields)
        ],
    }


def _native_with_payload(fields: list[dict]) -> dict:
    """Build a native ReplaySummary with a payload section."""
    result = _success()
    result["payload"] = {
        "status": "ok",
        "field_count": len(fields),
        "fields": [
            {"index": i, "type": f["type"], "source": f.get("source", "unknown")}
            for i, f in enumerate(fields)
        ],
    }
    return result


def _24_fields() -> list[dict]:
    """The standard 24-field backward knowledge shape."""
    fields = []
    for i in range(24):
        type_ = "string" if i % 2 == 0 else "number"
        source = "unknown"
        if i == 0:
            source = "challenge_type"
        elif i == 10:
            source = "timestamp"
        elif i == 23:
            source = "opaque"
        fields.append({"type": type_, "source": source})
    return fields


def test_payload_match() -> None:
    fields = _24_fields()
    snapshot = dict(SNAPSHOT, payload=_payload_snapshot(fields))
    native = _native_with_payload(fields)
    summary = dv.verdict(native, snapshot)
    assert summary["verdict"] == "PAYLOAD_MATCH"
    assert summary["payload_field_count"] == 24


def test_payload_match_with_unknown_type() -> None:
    """Fields with type 'unknown' (complex expressions) are valid and match."""
    fields = _24_fields()
    fields[5]["type"] = "unknown"  # complex expression, type not statically known
    snapshot = dict(SNAPSHOT, payload=_payload_snapshot(fields))
    native = _native_with_payload(fields)
    summary = dv.verdict(native, snapshot)
    assert summary["verdict"] == "PAYLOAD_MATCH"
    assert summary["payload_field_count"] == 24


def test_payload_divergence_field_type() -> None:
    fields_chrome = _24_fields()
    fields_native = _24_fields()
    fields_native[10]["type"] = "boolean"
    snapshot = dict(SNAPSHOT, payload=_payload_snapshot(fields_chrome))
    native = _native_with_payload(fields_native)
    summary = dv.verdict(native, snapshot)
    assert summary["verdict"] == "PAYLOAD_DIVERGENCE:10"
    assert summary["payload_divergence_field"] == 10
    assert summary["payload_divergence_reason"] == "type"


def test_payload_divergence_field_source() -> None:
    fields_chrome = _24_fields()
    fields_native = _24_fields()
    fields_native[0]["source"] = "constant"
    snapshot = dict(SNAPSHOT, payload=_payload_snapshot(fields_chrome))
    native = _native_with_payload(fields_native)
    summary = dv.verdict(native, snapshot)
    assert summary["verdict"] == "PAYLOAD_DIVERGENCE:0"
    assert summary["payload_divergence_field"] == 0
    assert summary["payload_divergence_reason"] == "source"


def test_payload_count_divergence() -> None:
    fields_chrome = _24_fields()
    fields_native = _24_fields()[:20]  # native found only 20 fields
    snapshot = dict(SNAPSHOT, payload=_payload_snapshot(fields_chrome))
    native = _native_with_payload(fields_native)
    summary = dv.verdict(native, snapshot)
    assert summary["verdict"] == "PAYLOAD_COUNT_DIVERGENCE"
    assert summary["payload_chrome_count"] == 24
    assert summary["payload_native_count"] == 20


def test_payload_missing_chrome() -> None:
    fields_native = _24_fields()
    snapshot = dict(SNAPSHOT)  # no payload key
    native = _native_with_payload(fields_native)
    summary = dv.verdict(native, snapshot)
    assert summary["verdict"] == "PAYLOAD_MISSING"
    assert summary["payload_missing_side"] == "chrome"


def test_payload_missing_native() -> None:
    fields_chrome = _24_fields()
    snapshot = dict(SNAPSHOT, payload=_payload_snapshot(fields_chrome))
    native = _success()  # no payload key
    summary = dv.verdict(native, snapshot)
    assert summary["verdict"] == "PAYLOAD_MISSING"
    assert summary["payload_missing_side"] == "native"


def test_payload_missing_both() -> None:
    snapshot = dict(SNAPSHOT)
    native = _success()
    summary = dv.verdict(native, snapshot)
    # Legacy results without a payload contract retain VM-only MATCH semantics.
    assert summary["verdict"] == "MATCH"


def test_native_payload_missing_is_not_legacy_vm_match() -> None:
    native = _success()
    native["payload"] = {"status": "missing", "field_count": 0, "fields": []}
    summary = dv.verdict(native, dict(SNAPSHOT))
    assert summary["verdict"] == "PAYLOAD_MISSING"
    assert summary["payload_missing_side"] == "native"
    assert summary["payload_native_status"] == "missing"
    assert summary["payload_native_count"] == 0


def test_native_payload_extraction_failure_is_not_native_clearance() -> None:
    native = _success()
    native["payload"] = {"status": "failed", "field_count": 0, "fields": []}
    summary = dv.verdict(native, dict(SNAPSHOT))
    assert summary["verdict"] == "PAYLOAD_EXTRACTION_FAILED"
    assert summary["payload_native_status"] == "failed"
    assert summary["payload_native_count"] == 0


def test_native_payload_extraction_failure_wins_over_payload_comparison() -> None:
    native = _success()
    native["payload"] = {"status": "failed", "field_count": 0, "fields": []}
    snapshot = dict(SNAPSHOT, payload=_payload_snapshot(_24_fields()))
    summary = dv.verdict(native, snapshot)
    assert summary["verdict"] == "PAYLOAD_EXTRACTION_FAILED"
    assert summary["verdict"] not in {"MATCH", "PAYLOAD_MATCH"}


def test_payload_divergence_first_mismatch_wins() -> None:
    fields_chrome = _24_fields()
    fields_native = _24_fields()
    fields_native[3]["type"] = "boolean"
    fields_native[7]["type"] = "boolean"
    snapshot = dict(SNAPSHOT, payload=_payload_snapshot(fields_chrome))
    native = _native_with_payload(fields_native)
    summary = dv.verdict(native, snapshot)
    assert summary["verdict"] == "PAYLOAD_DIVERGENCE:3"


def test_payload_divergence_after_entry_opcode_match() -> None:
    """Payload comparison runs only after entry+opcode match."""
    fields_chrome = _24_fields()
    fields_native = _24_fields()
    fields_native[0]["type"] = "boolean"
    snapshot = dict(SNAPSHOT, payload=_payload_snapshot(fields_chrome))
    native = _native_with_payload(fields_native)
    # Entry and opcode match (default _success values).
    summary = dv.verdict(native, snapshot)
    assert summary["verdict"] == "PAYLOAD_DIVERGENCE:0"


def test_payload_not_compared_when_entry_diverges() -> None:
    """Entry divergence short-circuits before payload comparison."""
    fields_chrome = _24_fields()
    fields_native = _24_fields()
    fields_native[0]["type"] = "boolean"
    snapshot = dict(SNAPSHOT, payload=_payload_snapshot(fields_chrome))
    native = _native_with_payload(fields_native)
    native["entry_key"] = 99  # force entry divergence
    summary = dv.verdict(native, snapshot)
    assert summary["verdict"] == "ENTRY_DIVERGENCE"


def test_payload_not_compared_when_opcode_diverges() -> None:
    """Opcode divergence short-circuits before payload comparison."""
    fields_chrome = _24_fields()
    fields_native = _24_fields()
    fields_native[0]["type"] = "boolean"
    snapshot = dict(SNAPSHOT, payload=_payload_snapshot(fields_chrome))
    native = _native_with_payload(fields_native)
    native["instructions"][0]["opcode"] = 17  # force opcode divergence
    summary = dv.verdict(native, snapshot)
    assert summary["verdict"] == "OPCODE_DIVERGENCE"


def test_payload_snapshot_invalid_schema() -> None:
    fields = _24_fields()
    snapshot = dict(SNAPSHOT, payload={"schema": "payload-snapshot-v2", "field_count": 24, "fields": fields})
    native = _native_with_payload(fields)
    summary = dv.verdict(native, snapshot)
    assert summary["verdict"] == "SNAPSHOT_INVALID"


def test_payload_native_invalid_shape() -> None:
    fields = _24_fields()
    snapshot = dict(SNAPSHOT, payload=_payload_snapshot(fields))
    native = _success()
    native["payload"] = {"field_count": "not-an-int", "fields": fields}
    summary = dv.verdict(native, snapshot)
    assert summary["verdict"] == "NATIVE_INVALID"


def test_payload_native_status_is_required_and_bounded() -> None:
    snapshot = dict(SNAPSHOT, payload=_payload_snapshot(_24_fields()))
    for status in (None, "unknown", "OK", True, [], {}):
        native = _native_with_payload(_24_fields())
        if status is None:
            del native["payload"]["status"]
        else:
            native["payload"]["status"] = status
        assert dv.verdict(native, snapshot)["verdict"] == "NATIVE_INVALID", status


def test_payload_non_ok_status_cannot_smuggle_field_evidence() -> None:
    for status in ("missing", "failed"):
        native = _native_with_payload(_24_fields()[:1])
        native["payload"]["status"] = status
        summary = dv.verdict(native, dict(SNAPSHOT))
        assert summary["verdict"] == "NATIVE_INVALID", status


def test_payload_ok_requires_nonempty_bounded_shape_metadata() -> None:
    empty = _success()
    empty["payload"] = {"status": "ok", "field_count": 0, "fields": []}
    assert dv.verdict(empty, dict(SNAPSHOT))["verdict"] == "NATIVE_INVALID"

    oversized = _native_with_payload([
        {"type": "string", "source": "constant"} for _ in range(65)
    ])
    assert dv.verdict(oversized, dict(SNAPSHOT))["verdict"] == "NATIVE_INVALID"


def test_payload_fields_reject_raw_values_without_echoing_them() -> None:
    import json

    native = _native_with_payload(_24_fields())
    native["payload"]["fields"][0]["value"] = "session=abc123"
    summary = dv.verdict(native, dict(SNAPSHOT, payload=_payload_snapshot(_24_fields())))
    assert summary["verdict"] == "NATIVE_INVALID"
    assert "session=abc123" not in json.dumps(summary)


def test_payload_snapshot_field_count_is_bounded() -> None:
    oversized = dict(SNAPSHOT, payload=_payload_snapshot([
        {"type": "string", "source": "constant"} for _ in range(65)
    ]))
    assert dv.verdict(_success(), oversized)["verdict"] == "SNAPSHOT_INVALID"


def test_payload_snapshot_rejects_raw_values_without_echoing_them() -> None:
    import json

    raw = dict(SNAPSHOT, payload=_payload_snapshot(_24_fields()))
    raw["payload"]["fields"][0]["value"] = "session=abc123"
    summary = dv.verdict(_native_with_payload(_24_fields()), raw)
    assert summary["verdict"] == "SNAPSHOT_INVALID"
    assert "session=abc123" not in json.dumps(summary)


def test_prefix_match_still_validates_native_payload_contract() -> None:
    native = _prefix_result(_prefix_metadata())
    native["payload"] = {"status": "failed", "field_count": 0, "fields": []}
    native["payload"]["field_count"] = -1
    summary = dv.verdict(native, dict(SNAPSHOT))
    assert summary["verdict"] == "NATIVE_INVALID"


def test_payload_summary_contains_no_raw_values() -> None:
    import json
    fields = _24_fields()
    snapshot = dict(SNAPSHOT, payload=_payload_snapshot(fields))
    native = _native_with_payload(fields)
    summary = dv.verdict(native, snapshot)
    encoded = json.dumps(summary)
    # Must not contain any raw field values, only types/sources.
    assert "string" in encoded  # type tags are OK
    # But no raw cookie/token values.
    assert "session=" not in encoded
    assert "abc123" not in encoded


def test_payload_snapshot_rejects_invented_type_tag() -> None:
    snapshot = dict(SNAPSHOT, payload=_payload_snapshot(_24_fields()))
    snapshot["payload"]["fields"][0]["type"] = "invented"
    summary = dv.verdict(_native_with_payload(_24_fields()), snapshot)
    assert summary["verdict"] == "SNAPSHOT_INVALID"


def test_payload_native_rejects_invented_source_tag() -> None:
    snapshot = dict(SNAPSHOT, payload=_payload_snapshot(_24_fields()))
    native = _native_with_payload(_24_fields())
    native["payload"]["fields"][0]["source"] = "invented"
    summary = dv.verdict(native, snapshot)
    assert summary["verdict"] == "NATIVE_INVALID"


def test_payload_unknown_source_is_unverified_not_a_divergence() -> None:
    fields_chrome = _24_fields()
    fields_chrome[0]["source"] = "unknown"
    fields_native = _24_fields()
    fields_native[0]["source"] = "timestamp"
    snapshot = dict(SNAPSHOT, payload=_payload_snapshot(fields_chrome))
    native = _native_with_payload(fields_native)
    summary = dv.verdict(native, snapshot)
    assert summary["verdict"] == "PAYLOAD_MATCH"
