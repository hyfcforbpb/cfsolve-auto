#!/usr/bin/env python3
"""Tests for the hybrid GBB + CDP Debugger capture module.

Tests the GBB extraction (program bytes + initial pab/qab metadata) and the
hybrid snapshot validation. CDP Debugger opcode capture is tested separately
with synthetic CDP transports.
"""
from __future__ import annotations

import json

import pytest

from cdp_hybrid_capture import (
    HybridCaptureError,
    HybridSnapshot,
    extract_gab_from_caller,
    extract_gbb_state,
    is_valid_program_bytes,
    pick_program_from_args,
)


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

    def test_named_key_param(self):
        """Named 'key' describes pab, not qab/cells metadata."""
        caller = {
            "args": [1, 42, "object"],
            "paramNames": ["pc", "key", "machine"],
        }
        assert extract_gab_from_caller(caller) is None

    def test_named_dispatchKey_param(self):
        """Named 'dispatchKey' describes pab, not qab/cells metadata."""
        caller = {
            "args": [1, 99, "object"],
            "paramNames": ["pc", "dispatchKey", "machine"],
        }
        assert extract_gab_from_caller(caller) is None

    def test_invalid_named_qab_fails_closed(self):
        """Invalid named qab (>255) fails closed, no fallback."""
        caller = {
            "args": [1, 999, {"base64": "ESIzRA==", "length": 4}, 73, "object"],
            "paramNames": ["pc", "qab", "prog", "keyReg", "extra"],
        }
        assert extract_gab_from_caller(caller) is None

    def test_shape_fallback_4_args(self):
        """Shape fallback: args[3] for 4+ arg callers."""
        caller = {
            "args": [1, "object", {"base64": "ESIzRA==", "length": 4}, 73, "object"],
        }
        assert extract_gab_from_caller(caller) == 73

    def test_shape_fallback_3_args(self):
        """Three-arg helper shapes are not the five-argument GBB signature."""
        caller = {
            "args": [1, 217, {"base64": "ESIzRA==", "length": 4}],
        }
        assert extract_gab_from_caller(caller) is None

    def test_qab_out_of_range_rejected(self):
        """qab > 255 is rejected."""
        caller = {
            "args": [1, "object", {"base64": "ESIzRA==", "length": 4}, 38791, "object"],
        }
        assert extract_gab_from_caller(caller) is None

    def test_qab_zero_accepted(self):
        """qab=0 is valid."""
        caller = {
            "args": [1, "object", {"base64": "ESIzRA==", "length": 4}, 0, "object"],
        }
        assert extract_gab_from_caller(caller) == 0

    def test_qab_255_accepted(self):
        """qab=255 is valid."""
        caller = {
            "args": [1, "object", {"base64": "ESIzRA==", "length": 4}, 255, "object"],
        }
        assert extract_gab_from_caller(caller) == 255

    def test_empty_caller_returns_none(self):
        """Empty caller event returns None."""
        assert extract_gab_from_caller({}) is None
        assert extract_gab_from_caller(None) is None

    def test_boolean_qab_rejected(self):
        """Boolean qab is rejected (Python bool is subclass of int)."""
        caller = {
            "args": [1, "object", {"base64": "ESIzRA==", "length": 4}, True, "object"],
        }
        assert extract_gab_from_caller(caller) is None


# ---------------------------------------------------------------------------
# Tests: is_valid_program_bytes
# ---------------------------------------------------------------------------

class TestIsValidProgramBytes:
    """Test program bytes validation."""

    def test_valid_uint8array(self):
        """Valid Uint8Array program bytes."""
        data = {"type": "[object Uint8Array]", "length": 4, "base64": "ESIzRA=="}
        assert is_valid_program_bytes(data) is True

    def test_empty_bytes_rejected(self):
        """Empty bytes are rejected."""
        data = {"type": "[object Uint8Array]", "length": 0, "base64": ""}
        assert is_valid_program_bytes(data) is False

    def test_all_zero_bytes_rejected(self):
        """All-zero bytes are rejected."""
        data = {"type": "[object Uint8Array]", "length": 4, "base64": "AAAAAA=="}
        assert is_valid_program_bytes(data) is False

    def test_handler_table_excluded(self):
        """Handler table bytes are excluded."""
        data = {"type": "[object Uint8Array]", "length": 4, "base64": "ESIzRA=="}
        assert is_valid_program_bytes(data, handler_b64="ESIzRA==") is False

    def test_native_code_string_rejected(self):
        """Native code strings are rejected."""
        data = {"type": "string", "length": 34, "base64": "ZnVuY3Rpb24=", "sample": "function apply() { [native code]}"}
        assert is_valid_program_bytes(data) is False

    def test_null_data_rejected(self):
        """Null data is rejected."""
        assert is_valid_program_bytes(None) is False
        assert is_valid_program_bytes({}) is False


# ---------------------------------------------------------------------------
# Tests: pick_program_from_args
# ---------------------------------------------------------------------------

class TestPickProgramFromArgs:
    """Test program bytes selection from caller arguments."""

    def test_prefers_typed_array(self):
        """Prefers Uint8Array over string."""
        args = [
            {"type": "string", "length": 4, "base64": "AAAA"},
            {"type": "[object Uint8Array]", "length": 4, "base64": "ESIzRA=="},
        ]
        result = pick_program_from_args(args)
        assert result["base64"] == "ESIzRA=="

    def test_fallback_to_string(self):
        """Falls back to string when no typed array."""
        args = [
            {"type": "string", "length": 4, "base64": "ESIzRA=="},
        ]
        result = pick_program_from_args(args)
        assert result["base64"] == "ESIzRA=="

    def test_excludes_handler_table(self):
        """Excludes handler table bytes."""
        args = [
            {"type": "[object Uint8Array]", "length": 4, "base64": "ESIzRA=="},
        ]
        result = pick_program_from_args(args, handler_b64="ESIzRA==")
        assert result is None

    def test_empty_args_returns_none(self):
        """Empty args returns None."""
        assert pick_program_from_args([]) is None
        assert pick_program_from_args(None) is None


# ---------------------------------------------------------------------------
# Tests: extract_gbb_state
# ---------------------------------------------------------------------------

class TestExtractGbbState:
    """Test GBB state extraction from probe traces."""

    def test_valid_gbb_trace(self):
        """Valid GBB trace with program bytes and qab."""
        trace = {
            "gbb": [{"pab": 0, "qab": 73}],
            "events": [
                {"t": "entry", "name": "startVM", "args": ["object", "object"]},
                {"t": "caller", "name": "runVM", "args": [1, "object", {"type": "[object Uint8Array]", "length": 4, "base64": "ESIzRA=="}, 73, "object"]},
                {"t": "call", "table": "handlers", "opcode": 0, "argc": 1, "tableBytes": {"type": "Array", "length": 256, "base64": "cyEeFbzi"}},
            ],
        }
        result = extract_gbb_state(trace)
        assert result["valid"] is True
        assert result["program_bytes_base64"] == "ESIzRA=="
        assert result["program_length"] == 4
        assert result["pab_initial"] == 0
        assert result["numeric_key"] == 73
        assert result["source"] == "gbb"

    def test_gbb_with_machine_da_fallback(self):
        """GBB falls back to machine.da when caller args have no program bytes."""
        trace = {
            "gbb": [{"pab": 0, "qab": 218}],
            "events": [
                {"t": "entry", "name": "startVM", "args": ["object", "object"]},
                {"t": "caller", "name": "runVM", "args": [1, "object", 0, 218, "object"]},
                {"t": "call", "table": "zI", "opcode": 0, "argc": 1, "machine": {"da": {"type": "[object Uint8Array]", "length": 8, "base64": "cyEeFbziDVo="}}},
            ],
        }
        result = extract_gbb_state(trace)
        assert result["program_bytes_base64"] == "cyEeFbziDVo="
        assert result["numeric_key"] == 218

    def test_empty_trace_returns_invalid(self):
        """Empty trace returns invalid."""
        trace = {"events": []}
        result = extract_gbb_state(trace)
        assert result["valid"] is False

    def test_no_caller_events_returns_invalid(self):
        """No caller events returns invalid."""
        trace = {
            "events": [
                {"t": "call", "table": "handlers", "opcode": 0, "argc": 1},
            ],
        }
        result = extract_gbb_state(trace)
        assert result["valid"] is False


# ---------------------------------------------------------------------------
# Tests: HybridSnapshot
# ---------------------------------------------------------------------------

class TestHybridSnapshot:
    """Test HybridSnapshot validation and summary."""

    def test_complete_snapshot(self):
        """Complete snapshot passes validation."""
        snapshot = HybridSnapshot(
            program_bytes_base64="ESIzRA==",
            program_length=4,
            pab_initial=0,
            numeric_key=73,
            opcode=0,
            table_name="handlers",
            source="hybrid",
        )
        assert snapshot.is_complete() is True
        summary = snapshot.summary()
        assert summary["complete"] is True
        assert summary["has_program_bytes"] is True
        assert summary["has_pab_initial"] is True
        assert summary["has_numeric_key"] is True
        assert summary["has_opcode"] is True
        assert summary["source"] == "hybrid"

    def test_missing_program_bytes_incomplete(self):
        """Missing program bytes makes snapshot incomplete."""
        snapshot = HybridSnapshot(
            pab_initial=0,
            numeric_key=73,
            opcode=0,
        )
        assert snapshot.is_complete() is False

    def test_missing_pab_initial_incomplete(self):
        """Missing initial pab makes snapshot incomplete even with qab metadata."""
        snapshot = HybridSnapshot(
            program_bytes_base64="ESIzRA==",
            program_length=4,
            opcode=0,
        )
        assert snapshot.is_complete() is False

    def test_missing_numeric_key_is_optional(self):
        """Cells metadata is optional when the real initial pab is present."""
        snapshot = HybridSnapshot(
            program_bytes_base64="ESIzRA==",
            program_length=4,
            pab_initial=0,
            opcode=0,
        )
        assert snapshot.is_complete() is True

    def test_missing_opcode_incomplete(self):
        """Missing opcode makes snapshot incomplete."""
        snapshot = HybridSnapshot(
            program_bytes_base64="ESIzRA==",
            program_length=4,
            pab_initial=0,
            numeric_key=73,
        )
        assert snapshot.is_complete() is False

    def test_pab_initial_out_of_range_incomplete(self):
        """Initial pab out of range makes snapshot incomplete."""
        snapshot = HybridSnapshot(
            program_bytes_base64="ESIzRA==",
            program_length=4,
            pab_initial=999,
            numeric_key=73,
            opcode=0,
        )
        assert snapshot.is_complete() is False

    def test_summary_no_raw_bytes(self):
        """Summary does not contain raw byte data."""
        snapshot = HybridSnapshot(
            program_bytes_base64="ESIzRA==",
            program_length=4,
            pab_initial=0,
            numeric_key=73,
            opcode=0,
            source="hybrid",
        )
        summary_str = json.dumps(snapshot.summary())
        assert "ESIzRA==" not in summary_str

    def test_summary_has_hash(self):
        """Summary contains a SHA-256 hash."""
        snapshot = HybridSnapshot(
            program_bytes_base64="ESIzRA==",
            program_length=4,
            pab_initial=0,
            numeric_key=73,
            opcode=0,
        )
        summary = snapshot.summary()
        assert "state_sha256" in summary
        assert len(summary["state_sha256"]) == 64


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
