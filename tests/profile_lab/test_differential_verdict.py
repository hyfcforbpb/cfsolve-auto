from __future__ import annotations

from tools.profile_lab import differential_verdict as dv

SNAPSHOT = {
    "artifact": {"sha256": "ab" * 32, "program_decoded_bytes": 40877},
    "program_table_base64": "AAAA",
    "gbb_entry": {"qab": 218},
    "first_opcode": 43,
    "first_dispatch": "pi",
}


def _success(entry_key: int = 218, opcode: int = 43) -> dict:
    return {
        "source_sha256": "ab" * 32,
        "program_bytes": 40877,
        "program_fnv1a64": "97aa8bacfe79b20e",
        "entry_pc": 12345,
        "entry_key": entry_key,
        "entry_key_matches_snapshot": entry_key == 218,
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
    assert summary["entry_key"] == 218
    assert summary["first_dispatch"] == "pi"


def test_entry_divergence() -> None:
    summary = dv.verdict(_success(entry_key=99), SNAPSHOT)
    assert summary["verdict"] == "ENTRY_DIVERGENCE"
    assert summary["entry_key"] == 99
    assert summary["expected_entry_key"] == 218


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


def test_snapshot_missing_qab_is_invalid() -> None:
    bad = dict(SNAPSHOT, gbb_entry={})
    assert dv.verdict(_success(), bad)["verdict"] == "SNAPSHOT_INVALID"
    bad2 = dict(SNAPSHOT, gbb_entry=None)
    assert dv.verdict(_success(), bad2)["verdict"] == "SNAPSHOT_INVALID"
    bad3 = dict(SNAPSHOT, gbb_entry={"qab": "218"})
    assert dv.verdict(_success(), bad3)["verdict"] == "SNAPSHOT_INVALID"


def test_snapshot_not_an_object_is_invalid() -> None:
    assert dv.verdict(_success(), [])["verdict"] == "SNAPSHOT_INVALID"


def test_malformed_snapshot_never_matches_even_with_perfect_native() -> None:
    # native agrees on every value, but a broken oracle must not ground a match
    bad = dict(SNAPSHOT, first_opcode=None)
    assert dv.verdict(_success(entry_key=218, opcode=43), bad)["verdict"] == "SNAPSHOT_INVALID"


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
