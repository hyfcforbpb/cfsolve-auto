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
