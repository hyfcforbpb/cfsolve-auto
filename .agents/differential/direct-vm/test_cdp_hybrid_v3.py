#!/usr/bin/env python3
"""Regression tests for cdp_hybrid_v3.py.

Tests the corrected hybrid GBB + CDP Debugger capture:
1. Rejects string-token program args (typed-array only)
2. Binds GBB to the real tV/wH entry (not arbitrary caller args)
3. Reads literal opcode from wH dispatch site (not fabricated)
4. Validates PC/key transitions across dispatches
5. Rejects decoy/helper dispatches (small program, literal-only tables)
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from cdp_hybrid_v3 import (
    CorrectedSnapshot,
    HybridV3Error,
    corrected_hybrid_capture,
    extract_gab_from_caller,
    find_real_gbb_entry,
    find_wh_dispatch_opcode,
    is_valid_typed_program_bytes,
    pick_typed_program_from_args,
)


def _trace_with_selected_dispatch() -> dict:
    return {
        "gbb": [{"pab": 0, "qab": 190}],
        "events": [
            {"t": "caller", "name": "tV", "site": 198599, "args": [
                "object", {"type": "[object Uint8Array]", "length": 40888, "base64": "OkPs9lPtkLA="},
                90, 38791, 190, False,
            ]},
            {"t": "call", "table": "wH", "opcode": 206, "site": 101, "caller": "tV", "elementKind": "functions"},
            {"t": "caller", "name": "tV", "site": 198599, "args": [
                "object", {"type": "[object Uint8Array]", "length": 40888, "base64": "OkPs9lPtkLA="},
                133, 3, 190, False,
            ]},
            {"t": "call", "table": "wH", "opcode": 81, "site": 202, "caller": "tV", "elementKind": "functions"},
        ],
    }


# ---------------------------------------------------------------------------
# Tests: is_valid_typed_program_bytes
# ---------------------------------------------------------------------------

class TestIsValidTypedProgramBytes:
    """Test typed-array-only program bytes validation."""

    def test_valid_uint8array(self):
        """Valid Uint8Array program bytes."""
        data = {"type": "[object Uint8Array]", "length": 40888, "base64": "OkPs9lPtkLA="}
        assert is_valid_typed_program_bytes(data) is True

    def test_valid_array(self):
        """Valid Array program bytes."""
        data = {"type": "Array", "length": 256, "base64": "OkPs9lPtkLA="}
        assert is_valid_typed_program_bytes(data) is True

    def test_string_token_rejected(self):
        """String tokens are rejected for hybrid."""
        data = {"type": "string", "length": 25, "base64": "XzcxYmE0YmEyYzg2NDk4"}
        assert is_valid_typed_program_bytes(data) is False

    def test_empty_bytes_rejected(self):
        """Empty bytes are rejected."""
        data = {"type": "[object Uint8Array]", "length": 0, "base64": ""}
        assert is_valid_typed_program_bytes(data) is False

    def test_all_zero_bytes_rejected(self):
        """All-zero bytes are rejected."""
        data = {"type": "[object Uint8Array]", "length": 4, "base64": "AAAAAA=="}
        assert is_valid_typed_program_bytes(data) is False

    def test_handler_table_excluded(self):
        """Handler table bytes are excluded."""
        data = {"type": "[object Uint8Array]", "length": 40888, "base64": "OkPs9lPtkLA="}
        assert is_valid_typed_program_bytes(data, handler_b64="OkPs9lPtkLA=") is False

    def test_null_data_rejected(self):
        """Null data is rejected."""
        assert is_valid_typed_program_bytes(None) is False
        assert is_valid_typed_program_bytes({}) is False

    def test_native_code_string_rejected(self):
        """Native code strings are rejected."""
        data = {"type": "string", "length": 34, "base64": "ZnVuY3Rpb24=", "sample": "function apply() { [native code]}"}
        assert is_valid_typed_program_bytes(data) is False


# ---------------------------------------------------------------------------
# Tests: pick_typed_program_from_args
# ---------------------------------------------------------------------------

class TestPickTypedProgramFromArgs:
    """Test typed-array-only program bytes selection."""

    def test_prefers_typed_array(self):
        """Prefers Uint8Array over other types."""
        args = [
            {"type": "string", "length": 25, "base64": "XzcxYmE0YmEyYzg2NDk4"},
            {"type": "[object Uint8Array]", "length": 40888, "base64": "OkPs9lPtkLA="},
        ]
        result = pick_typed_program_from_args(args)
        assert result["base64"] == "OkPs9lPtkLA="

    def test_rejects_string_only_args(self):
        """Rejects args with only string tokens."""
        args = [
            {"type": "string", "length": 25, "base64": "XzcxYmE0YmEyYzg2NDk4"},
        ]
        result = pick_typed_program_from_args(args)
        assert result is None

    def test_rejects_mixed_with_only_strings(self):
        """Rejects when all valid candidates are strings."""
        args = [
            {"type": "string", "length": 25, "base64": "XzcxYmE0YmEyYzg2NDk4"},
            {"type": "string", "length": 34, "base64": "ZnVuY3Rpb24="},
        ]
        result = pick_typed_program_from_args(args)
        assert result is None

    def test_excludes_handler_table(self):
        """Excludes handler table bytes."""
        args = [
            {"type": "[object Uint8Array]", "length": 40888, "base64": "OkPs9lPtkLA="},
        ]
        result = pick_typed_program_from_args(args, handler_b64="OkPs9lPtkLA=")
        assert result is None

    def test_empty_args_returns_none(self):
        """Empty args returns None."""
        assert pick_typed_program_from_args([]) is None
        assert pick_typed_program_from_args(None) is None


# ---------------------------------------------------------------------------
# Tests: find_real_gbb_entry
# ---------------------------------------------------------------------------

class TestFindRealGbbEntry:
    """Test real GBB entry detection from probe traces."""

    def test_finds_tV_entry(self):
        """Finds the real tV entry with 40888-byte program and qab=190."""
        trace = {
            "gbb": [{"pab": 0, "qab": 190}],
            "events": [
                {"t": "entry", "name": "startVM", "args": ["object", "object"]},
                {"t": "caller", "name": "tV", "site": 198599, "args": [
                    "object",
                    {"type": "[object Uint8Array]", "length": 40888, "base64": "OkPs9lPtkLA="},
                    90, 38791, 190, False,
                ]},
                {"t": "caller", "name": "tV", "site": 198599, "args": [
                    "object",
                    {"type": "[object Uint8Array]", "length": 40888, "base64": "OkPs9lPtkLA="},
                    133, 3, 190, False,
                ]},
                {"t": "call", "table": "wH", "opcode": 206, "argc": 2, "caller": "tV", "elementKind": "functions"},
                {"t": "call", "table": "wH", "opcode": 81, "argc": 2, "caller": "tV", "elementKind": "functions"},
            ],
        }
        result = find_real_gbb_entry(trace)
        assert result["valid"] is True
        assert result["program_length"] == 40888
        assert result["pab_initial"] == 0
        assert result["numeric_key"] == 190
        assert result["gbb_caller_name"] == "tV"
        assert result["gbb_site"] == 198599
        assert result["table_name"] == "wH"
        assert len(result["pc_transitions"]) > 1
        assert len(result["key_transitions"]) > 1

    def test_rejects_small_program(self):
        """Rejects GBB entries with small program bytes (<100)."""
        trace = {
            "events": [
                {"t": "caller", "name": "fn_474067", "args": [
                    "object",
                    {"type": "string", "length": 25, "base64": "XzcxYmE0YmEyYzg2NDk4"},
                    0,
                ]},
                {"t": "call", "table": "wH", "opcode": 85, "argc": 1, "caller": "fn_474067", "elementKind": "functions"},
            ],
        }
        result = find_real_gbb_entry(trace)
        assert result["valid"] is False

    def test_rejects_string_program(self):
        """Rejects GBB entries with string program bytes."""
        trace = {
            "events": [
                {"t": "caller", "name": "tV", "args": [
                    "object",
                    {"type": "string", "length": 40888, "base64": "OkPs9lPtkLA="},
                    90, 38791, 190, False,
                ]},
                {"t": "call", "table": "wH", "opcode": 206, "argc": 2, "caller": "tV", "elementKind": "functions"},
            ],
        }
        result = find_real_gbb_entry(trace)
        assert result["valid"] is False

    def test_empty_trace_returns_invalid(self):
        """Empty trace returns invalid."""
        trace = {"events": []}
        result = find_real_gbb_entry(trace)
        assert result["valid"] is False

    def test_single_dispatch_with_pc_and_key_samples_is_valid(self):
        trace = {"gbb": _trace_with_selected_dispatch()["gbb"], "events": [_trace_with_selected_dispatch()["events"][2], _trace_with_selected_dispatch()["events"][3]]}
        result = find_real_gbb_entry(trace)
        assert result["valid"] is True
        assert result["pc_transitions"] == [133]
        assert result["key_transitions"] == [3]
        assert result["opcode"] == 81
        assert result["opcode_site"] == 202

    def test_selected_gbb_uses_nearest_subsequent_matching_call(self):
        result = find_real_gbb_entry(_trace_with_selected_dispatch())
        assert result["opcode"] == 206
        assert result["opcode_site"] == 101

    def test_latest_unpaired_gbb_does_not_hide_earlier_valid_pair(self):
        trace = _trace_with_selected_dispatch()
        trace["events"].append({
            "t": "caller", "name": "tV", "site": 198599, "args": [
                "object", {"type": "[object Uint8Array]", "length": 40888, "base64": "OkPs9lPtkLA="},
                200, 8, 190, False,
            ],
        })
        result = find_real_gbb_entry(trace)
        assert result["valid"] is True
        assert result["pc_transitions"] == [90, 133, 200]
        assert result["opcode"] == 206
        assert result["opcode_site"] == 101

    def test_nested_caller_path_binds_outer_gbb_to_inner_dispatch(self):
        trace = {"gbb": [{"pab": 0, "qab": 190}], "events": [
            {"t": "caller", "name": "tV", "site": 198599, "args": [
                "object", {"type": "[object Uint8Array]", "length": 40888, "base64": "OkPs9lPtkLA="},
                90, 38791, 190, False,
            ]},
            {"t": "call", "table": "wH", "opcode": 81, "site": 202,
             "caller": "go", "callerPath": ["tV", "go"], "elementKind": "functions"},
        ]}
        result = find_real_gbb_entry(trace)
        assert result["valid"] is True
        assert result["gbb_caller_name"] == "tV"
        assert result["opcode"] == 81

    def test_missing_initial_gbb_pab_fails_closed(self):
        trace = _trace_with_selected_dispatch()
        del trace["gbb"]
        result = find_real_gbb_entry(trace)
        assert result["valid"] is False
        assert result["reason"] == "no_valid_initial_gbb_pab"


class TestOfflineCorrectedCapture:
    def test_observed_opcode_wins_over_mismatched_first_source_literal(self):
        source = "var x = (0, wH[99])(machine); var y = (0, wH[81])(machine);"
        snapshot = corrected_hybrid_capture(_trace_with_selected_dispatch(), source)
        assert snapshot.opcode == 206
        assert snapshot.has_pc_transitions() is True

    def test_single_dispatch_capture_needs_no_cdp(self):
        trace = {"gbb": _trace_with_selected_dispatch()["gbb"], "events": [_trace_with_selected_dispatch()["events"][2], _trace_with_selected_dispatch()["events"][3]]}
        snapshot = corrected_hybrid_capture(trace, "no source dispatch is needed")
        assert snapshot.opcode == 81

    def test_missing_observed_nonliteral_opcode_requires_cdp(self):
        trace = _trace_with_selected_dispatch()
        for event in trace["events"]:
            if event["t"] == "call":
                event.pop("opcode")
        with pytest.raises(HybridV3Error) as caught:
            corrected_hybrid_capture(trace, " " * 101 + "(0, wH[SQ])(machine);")
        assert caught.value.code == "cdp_required"
        assert caught.value.detail == {"reason": "non_literal_dispatch"}

    def test_nonliteral_debugger_uses_selected_dispatch_site(self, monkeypatch):
        trace = _trace_with_selected_dispatch()
        for event in trace["events"]:
            if event["t"] == "call":
                event.pop("opcode")
        source = " " * 101 + "(0, wH[SQ])(machine);" + " " * (202 - 101 - len("(0, wH[SQ])(machine);")) + "(0, wH[81])(machine);"
        observed = {}

        def fake_debugger(ws_url, orchestrator, table, target_url, *, dispatch_offset=None):
            observed["offset"] = dispatch_offset
            return {"valid": True, "opcode": 81}

        monkeypatch.setattr("cdp_hybrid_v3.capture_opcode_from_debugger", fake_debugger)
        snapshot = corrected_hybrid_capture(trace, source, "ws://offline.invalid")
        assert snapshot.opcode == 81
        assert observed["offset"] == 101

    def test_cli_literal_trace_does_not_connect_to_cdp(self, tmp_path: Path):
        trace_path = tmp_path / "trace.json"
        trace_path.write_text(json.dumps(_trace_with_selected_dispatch()), encoding="utf-8")
        source_path = tmp_path / "orchestrator.js"
        source_path.write_text("var x = (0, wH[206])(machine);", encoding="utf-8")
        output_path = tmp_path / "snapshot.json"
        result = subprocess.run(
            [sys.executable, str(Path(__file__).with_name("cdp_hybrid_v3.py")), str(trace_path),
             "--orchestrator", str(source_path), "--output", str(output_path)],
            capture_output=True, text=True, timeout=10, check=False,
        )
        assert result.returncode == 0, result.stderr
        assert json.loads(output_path.read_text(encoding="utf-8"))["opcode"] == 206


# ---------------------------------------------------------------------------
# Tests: find_wh_dispatch_opcode
# ---------------------------------------------------------------------------

class TestFindWhDispatchOpcode:
    """Test wH dispatch opcode detection from orchestrator source."""

    def test_literal_opcode(self):
        """Reads literal opcode from wH dispatch site."""
        source = "var x = (0, wH[206])(machine);"
        result = find_wh_dispatch_opcode(source, "wH")
        assert result["valid"] is True
        assert result["opcode"] == 206
        assert result["source"] == "source_constant"

    def test_non_literal_opcode(self):
        """Non-literal index needs runtime evaluation."""
        source = "var x = (0, wH[SQ])(machine);"
        result = find_wh_dispatch_opcode(source, "wH")
        assert result["valid"] is True
        assert result["opcode"] is None
        assert result["source"] == "runtime_evaluation"

    def test_no_dispatch_for_table(self):
        """Returns invalid when table has no dispatch sites."""
        source = "var x = (0, zI[0])(machine);"
        result = find_wh_dispatch_opcode(source, "wH")
        assert result["valid"] is False


# ---------------------------------------------------------------------------
# Tests: CorrectedSnapshot
# ---------------------------------------------------------------------------

class TestCorrectedSnapshot:
    """Test CorrectedSnapshot validation and summary."""

    def test_complete_snapshot(self):
        """Complete snapshot passes validation."""
        snapshot = CorrectedSnapshot(
            program_bytes_base64="OkPs9lPtkLA=",
            program_length=40888,
            pab_initial=0,
            numeric_key=190,
            opcode=206,
            table_name="wH",
            gbb_caller_name="tV",
            gbb_site=198599,
            pc_transitions=[90, 133, 36],
            key_transitions=[38791, 3, 8],
            source="hybrid",
        )
        assert snapshot.is_complete() is True
        assert snapshot.has_pc_transitions() is True
        assert snapshot.has_key_transitions() is True

    def test_small_program_incomplete(self):
        """Small program bytes makes snapshot incomplete."""
        snapshot = CorrectedSnapshot(
            program_bytes_base64="XzcxYmE0YmEyYzg2NDk4",
            program_length=25,
            pab_initial=0,
            numeric_key=0,
            opcode=85,
        )
        assert snapshot.is_complete() is False

    def test_missing_opcode_incomplete(self):
        """Missing opcode makes snapshot incomplete."""
        snapshot = CorrectedSnapshot(
            program_bytes_base64="OkPs9lPtkLA=",
            program_length=40888,
            pab_initial=0,
            numeric_key=190,
        )
        assert snapshot.is_complete() is False

    def test_summary_no_raw_bytes(self):
        """Summary does not contain raw byte data."""
        snapshot = CorrectedSnapshot(
            program_bytes_base64="OkPs9lPtkLA=",
            program_length=40888,
            pab_initial=0,
            numeric_key=190,
            opcode=206,
            source="hybrid",
        )
        summary_str = json.dumps(snapshot.summary())
        assert "OkPs9lPtkLA=" not in summary_str

    def test_summary_has_hash(self):
        """Summary contains a SHA-256 hash."""
        snapshot = CorrectedSnapshot(
            program_bytes_base64="OkPs9lPtkLA=",
            program_length=40888,
            pab_initial=0,
            numeric_key=190,
            opcode=206,
        )
        summary = snapshot.summary()
        assert "state_sha256" in summary
        assert len(summary["state_sha256"]) == 64

    def test_no_pc_transitions_flagged(self):
        """One PC sample is evidence; an empty sample list is not."""
        snapshot = CorrectedSnapshot(
            program_bytes_base64="OkPs9lPtkLA=",
            program_length=40888,
            pab_initial=0,
            numeric_key=190,
            opcode=206,
            pc_transitions=[90],
        )
        assert snapshot.has_pc_transitions() is True
        snapshot.pc_transitions = []
        assert snapshot.has_pc_transitions() is False


# ---------------------------------------------------------------------------
# Tests: extract_gab_from_caller
# ---------------------------------------------------------------------------

class TestExtractQabFromCaller:
    """Test qab extraction from GBB caller events."""

    def test_named_qab_param(self):
        """Named qab parameter takes precedence."""
        caller = {
            "args": [1, 73, {"base64": "ESIzRA==", "length": 4}, 999, "object"],
            "paramNames": ["pc", "qab", "prog", "keyReg", "extra"],
        }
        assert extract_gab_from_caller(caller) == 73

    def test_shape_fallback_4_args(self):
        """Shape fallback: args[3] for 4+ arg callers."""
        caller = {
            "args": [1, "object", {"base64": "ESIzRA==", "length": 4}, 73, "object"],
        }
        assert extract_gab_from_caller(caller) == 73

    def test_qab_out_of_range_rejected(self):
        """qab > 255 is rejected."""
        caller = {
            "args": [1, "object", {"base64": "ESIzRA==", "length": 4}, 38791, "object"],
        }
        assert extract_gab_from_caller(caller) is None

    def test_boolean_qab_rejected(self):
        """Boolean qab is rejected."""
        caller = {
            "args": [1, "object", {"base64": "ESIzRA==", "length": 4}, True, "object"],
        }
        assert extract_gab_from_caller(caller) is None


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
