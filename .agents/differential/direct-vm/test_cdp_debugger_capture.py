#!/usr/bin/env python3
"""Synthetic CDP Debugger capture tests.

Tests the CDP Debugger-based dispatch capture module against a fake CDP
transport that simulates Debugger.paused events with realistic call frame
data. No real browser is needed — the fake transport validates that our
CDP method calls are correct and that we extract the right state from
Debugger.paused events.

TDD: these tests are written BEFORE the implementation.
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

# Import the module under test (will fail until we create it).
from cdp_debugger_capture import (
    CDPDebuggerCapture,
    CaptureError,
    CaptureResult,
    extract_dispatch_state,
    extract_payload_shape,
    validate_snapshot,
)


# ---------------------------------------------------------------------------
# Fake CDP transport for synthetic testing
# ---------------------------------------------------------------------------

class FakeCDPTransport:
    """Simulates a CDP WebSocket connection for testing.

    Records all method calls and can be programmed to return specific
    responses and emit events (like Debugger.paused).
    """

    def __init__(self):
        self.calls: list[dict[str, Any]] = []
        self.responses: dict[str, dict[str, Any]] = {}
        self.events: list[dict[str, Any]] = []
        self._id_counter = 0
        self.closed = False

    def send(self, data: str) -> None:
        msg = json.loads(data)
        self.calls.append(msg)

    def recv(self) -> str:
        """Return the next queued event or response."""
        if self.events:
            return json.dumps(self.events.pop(0))
        # Default: return a generic success response for the last call.
        if self.calls:
            last = self.calls[-1]
            mid = last.get("id", 0)
            method = last.get("method", "")
            if method in self.responses:
                return json.dumps({"id": mid, "result": self.responses[method]})
            return json.dumps({"id": mid, "result": {}})
        return json.dumps({"id": 0, "result": {}})

    def close(self) -> None:
        self.closed = True

    def settimeout(self, timeout: float) -> None:
        pass

    # --- Test helpers ---

    def queue_paused_event(
        self,
        call_frames: list[dict[str, Any]],
        reason: str = "instrumentation",
    ) -> None:
        """Queue a Debugger.paused event with the given call frames."""
        self.events.append({
            "method": "Debugger.paused",
            "params": {
                "callFrames": call_frames,
                "reason": reason,
            },
        })

    def queue_response(self, method: str, result: dict[str, Any]) -> None:
        """Set the response for a specific CDP method."""
        self.responses[method] = result

    def get_calls_for_method(self, method: str) -> list[dict[str, Any]]:
        return [c for c in self.calls if c.get("method") == method]


def make_call_frame(
    function_name: str,
    call_frame_id: str = "cf-1",
    script_id: str = "script-1",
    line: int = 10,
    column: int = 5,
    scope_chain: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build a realistic CDP CallFrame object."""
    return {
        "callFrameId": call_frame_id,
        "functionName": function_name,
        "location": {
            "scriptId": script_id,
            "lineNumber": line,
            "columnNumber": column,
        },
        "scopeChain": scope_chain or [
            {
                "type": "local",
                "object": {
                    "type": "object",
                    "objectId": "scope-local-1",
                    "className": "Object",
                },
            },
            {
                "type": "global",
                "object": {
                    "type": "object",
                    "objectId": "scope-global-1",
                    "className": "Window",
                },
            },
        ],
        "this": {
            "type": "object",
            "objectId": "this-1",
            "className": "Object",
        },
    }


def make_remote_object(
    object_id: str,
    class_name: str = "Object",
    description: str = "",
    subtype: str | None = None,
) -> dict[str, Any]:
    """Build a CDP RemoteObject."""
    obj: dict[str, Any] = {
        "type": "object",
        "objectId": object_id,
        "className": class_name,
    }
    if description:
        obj["description"] = description
    if subtype:
        obj["subtype"] = subtype
    return obj


# ---------------------------------------------------------------------------
# Tests: CDP method call sequence
# ---------------------------------------------------------------------------

class TestCDPMethodSequence:
    """Verify the capture module issues the correct CDP commands."""

    def test_enables_debugger_domain(self):
        """Must call Debugger.enable before setting breakpoints."""
        transport = FakeCDPTransport()
        capture = CDPDebuggerCapture(transport)
        capture.enable()
        methods = [c["method"] for c in transport.calls]
        assert "Debugger.enable" in methods

    def test_enables_runtime_domain(self):
        """Must call Runtime.enable for object inspection."""
        transport = FakeCDPTransport()
        capture = CDPDebuggerCapture(transport)
        capture.enable()
        methods = [c["method"] for c in transport.calls]
        assert "Runtime.enable" in methods

    def test_tries_instrumentation_breakpoint_first(self):
        """Must try Debugger.setInstrumentationBreakpoint beforeCall first."""
        transport = FakeCDPTransport()
        capture = CDPDebuggerCapture(transport)
        capture.enable()
        capture.set_capture_breakpoint()
        methods = [c["method"] for c in transport.calls]
        assert "Debugger.setInstrumentationBreakpoint" in methods
        bp_calls = transport.get_calls_for_method("Debugger.setInstrumentationBreakpoint")
        assert bp_calls[0]["params"]["instrumentation"] == "beforeCall"

    def test_falls_back_to_script_parsed_when_instrumentation_unsupported(self):
        """When setInstrumentationBreakpoint fails, fall back to scriptParsed."""
        transport = FakeCDPTransport()
        capture = CDPDebuggerCapture(transport)
        capture.enable()
        # Simulate instrumentation breakpoint failure.
        transport.responses["Debugger.setInstrumentationBreakpoint"] = {
            "error": {"code": -32601, "message": "Method not found"}
        }
        capture.set_capture_breakpoint()
        methods = [c["method"] for c in transport.calls]
        # Should have tried instrumentation first, then fallen back.
        assert "Debugger.setInstrumentationBreakpoint" in methods

    def test_resume_after_pause(self):
        """Must call Debugger.resume after capturing state from a pause."""
        transport = FakeCDPTransport()
        capture = CDPDebuggerCapture(transport)
        capture.enable()
        frame = make_call_frame("runVM")
        transport.queue_paused_event([frame])
        transport.queue_response("Debugger.resume", {})
        capture.capture_once()
        methods = [c["method"] for c in transport.calls]
        assert "Debugger.resume" in methods


# ---------------------------------------------------------------------------
# Tests: Dispatch state extraction from call frames
# ---------------------------------------------------------------------------

class TestExtractDispatchState:
    """Verify extraction of dispatch machine/program bytes and numeric key."""

    def test_extracts_function_name_from_frame(self):
        """The function name identifies the dispatch function."""
        frame = make_call_frame("runVM")
        state = extract_dispatch_state(frame, {})
        assert state["function_name"] == "runVM"

    def test_extracts_call_frame_id(self):
        """callFrameId is needed for Debugger.evaluateOnCallFrame."""
        frame = make_call_frame("runVM", call_frame_id="cf-42")
        state = extract_dispatch_state(frame, {})
        assert state["call_frame_id"] == "cf-42"

    def test_extracts_script_location(self):
        """Script location identifies the dispatch site."""
        frame = make_call_frame("runVM", script_id="s-99", line=42, column=10)
        state = extract_dispatch_state(frame, {})
        assert state["location"]["scriptId"] == "s-99"
        assert state["location"]["lineNumber"] == 42

    def test_extracts_scope_object_ids(self):
        """Scope chain objectIds are needed for variable inspection."""
        frame = make_call_frame("runVM")
        state = extract_dispatch_state(frame, {})
        assert len(state["scope_object_ids"]) > 0
        assert state["scope_object_ids"][0] == "scope-local-1"

    def test_extracts_this_object_id(self):
        """The `this` object may contain the machine state."""
        frame = make_call_frame("runVM")
        state = extract_dispatch_state(frame, {})
        assert state["this_object_id"] == "this-1"


# ---------------------------------------------------------------------------
# Tests: Payload shape extraction from XHR.send arguments
# ---------------------------------------------------------------------------

class TestExtractPayloadShape:
    """Verify extraction of payload field shape from XMLHttpRequest.send."""

    def test_detects_xhr_send_function(self):
        """Must recognize XMLHttpRequest.send as a capture target."""
        frame = make_call_frame("send")
        frame["this"] = make_remote_object("xhr-1", class_name="XMLHttpRequest")
        assert extract_payload_shape(frame, {}) is not None

    def test_ignores_non_xhr_functions(self):
        """Must not capture non-XHR function calls."""
        frame = make_call_frame("runVM")
        assert extract_payload_shape(frame, {}) is None

    def test_extracts_send_argument_type(self):
        """Must capture the type of the send() argument."""
        frame = make_call_frame("send")
        frame["this"] = make_remote_object("xhr-1", class_name="XMLHttpRequest")
        # Simulate evaluateOnCallFrame returning argument info.
        eval_result = {
            "result": {
                "type": "object",
                "value": {
                    "argType": "string",
                    "argLength": 256,
                    "fieldNames": ["payload", "token", "key"],
                },
            },
        }
        shape = extract_payload_shape(frame, eval_result)
        assert shape is not None
        assert shape["arg_type"] == "string"

    def test_extracts_payload_field_names(self):
        """Must capture the field names of the payload object."""
        frame = make_call_frame("send")
        frame["this"] = make_remote_object("xhr-1", class_name="XMLHttpRequest")
        eval_result = {
            "result": {
                "type": "object",
                "value": {
                    "argType": "object",
                    "fieldNames": ["payload", "token", "key", "timestamp"],
                },
            },
        }
        shape = extract_payload_shape(frame, eval_result)
        assert shape is not None
        assert "payload" in shape["field_names"]
        assert "token" in shape["field_names"]


# ---------------------------------------------------------------------------
# Tests: Snapshot validation
# ---------------------------------------------------------------------------

class TestValidateSnapshot:
    """Verify fail-closed bounded output validation."""

    def test_valid_snapshot_passes(self):
        """A complete snapshot with all required fields passes validation."""
        snapshot = {
            "dispatch": {
                "function_name": "runVM",
                "call_frame_id": "cf-1",
                "location": {"scriptId": "s-1", "lineNumber": 10},
                "program_bytes_base64": "ESIzRA==",
                "program_length": 4,
                "numeric_key": 73,
            },
            "payload": {
                "arg_type": "string",
                "field_names": ["payload", "token"],
            },
        }
        result = validate_snapshot(snapshot)
        assert result["valid"] is True

    def test_missing_program_bytes_fails(self):
        """Missing program bytes must fail closed."""
        snapshot = {
            "dispatch": {
                "function_name": "runVM",
                "call_frame_id": "cf-1",
                "location": {"scriptId": "s-1", "lineNumber": 10},
                "program_bytes_base64": None,
                "program_length": 0,
                "numeric_key": 73,
            },
        }
        result = validate_snapshot(snapshot)
        assert result["valid"] is False
        assert "program_bytes" in result["error"]

    def test_missing_numeric_key_fails(self):
        """Missing numeric key must fail closed."""
        snapshot = {
            "dispatch": {
                "function_name": "runVM",
                "call_frame_id": "cf-1",
                "location": {"scriptId": "s-1", "lineNumber": 10},
                "program_bytes_base64": "ESIzRA==",
                "program_length": 4,
                "numeric_key": None,
            },
        }
        result = validate_snapshot(snapshot)
        assert result["valid"] is False
        assert "numeric_key" in result["error"]

    def test_numeric_key_out_of_range_fails(self):
        """Numeric key outside 0-255 must fail closed."""
        snapshot = {
            "dispatch": {
                "function_name": "runVM",
                "call_frame_id": "cf-1",
                "location": {"scriptId": "s-1", "lineNumber": 10},
                "program_bytes_base64": "ESIzRA==",
                "program_length": 4,
                "numeric_key": 999,
            },
        }
        result = validate_snapshot(snapshot)
        assert result["valid"] is False

    def test_empty_program_bytes_fails(self):
        """Empty program bytes string must fail closed."""
        snapshot = {
            "dispatch": {
                "function_name": "runVM",
                "call_frame_id": "cf-1",
                "location": {"scriptId": "s-1", "lineNumber": 10},
                "program_bytes_base64": "",
                "program_length": 0,
                "numeric_key": 73,
            },
        }
        result = validate_snapshot(snapshot)
        assert result["valid"] is False

    def test_bounded_output_no_raw_logs(self):
        """Validation result must not contain raw byte data."""
        snapshot = {
            "dispatch": {
                "function_name": "runVM",
                "call_frame_id": "cf-1",
                "location": {"scriptId": "s-1", "lineNumber": 10},
                "program_bytes_base64": "ESIzRA==",
                "program_length": 4,
                "numeric_key": 73,
            },
        }
        result = validate_snapshot(snapshot)
        # The result should only contain boolean/string summaries.
        result_str = json.dumps(result)
        assert "ESIzRA==" not in result_str


# ---------------------------------------------------------------------------
# Tests: CaptureResult bounded output
# ---------------------------------------------------------------------------

class TestCaptureResult:
    """Verify CaptureResult produces bounded, fail-closed output."""

    def test_result_has_bounded_summary(self):
        """CaptureResult.summary() must return only counts/booleans/hash."""
        result = CaptureResult(
            dispatch_state={
                "function_name": "runVM",
                "program_bytes_base64": "ESIzRA==",
                "numeric_key": 73,
            },
            payload_shape={"arg_type": "string"},
            raw_frames=[],
        )
        summary = result.summary()
        assert "captured" in summary
        assert "state_sha256" in summary
        # Must NOT contain raw bytes.
        summary_str = json.dumps(summary)
        assert "ESIzRA==" not in summary_str

    def test_result_fail_closed_on_error(self):
        """CaptureResult with error must have captured=False."""
        result = CaptureResult(
            dispatch_state=None,
            payload_shape=None,
            raw_frames=[],
            error=CaptureError("oracle_not_reached"),
        )
        summary = result.summary()
        assert summary["captured"] is False
        assert summary["error_code"] == "oracle_not_reached"


# ---------------------------------------------------------------------------
# Tests: Integration — full capture flow with fake transport
# ---------------------------------------------------------------------------

class TestFullCaptureFlow:
    """Integration tests using the fake CDP transport."""

    def test_capture_dispatch_from_paused_event(self):
        """Full flow: enable → set breakpoint → paused → extract → resume."""
        transport = FakeCDPTransport()
        capture = CDPDebuggerCapture(transport)
        capture.enable()
        capture.set_capture_breakpoint()

        # Simulate a Debugger.paused event with a dispatch frame.
        frame = make_call_frame("runVM")
        transport.queue_paused_event([frame])

        # Queue responses for the evaluation calls.
        transport.queue_response("Debugger.evaluateOnCallFrame", {
            "result": {
                "type": "object",
                "value": {
                    "programBytes": "ESIzRA==",
                    "programLength": 4,
                    "numericKey": 73,
                },
            },
        })
        transport.queue_response("Debugger.resume", {})

        result = capture.capture_once()
        assert result.dispatch_state is not None
        assert result.dispatch_state["function_name"] == "runVM"

    def test_capture_skips_non_dispatch_frames(self):
        """Frames that don't match dispatch pattern are skipped."""
        transport = FakeCDPTransport()
        capture = CDPDebuggerCapture(transport)
        capture.enable()
        capture.set_capture_breakpoint()

        # Queue a non-dispatch frame.
        frame = make_call_frame("unrelatedFunction")
        transport.queue_paused_event([frame])
        transport.queue_response("Debugger.resume", {})

        result = capture.capture_once()
        # Should not have captured dispatch state from unrelated function.
        assert result.dispatch_state is None or result.dispatch_state.get("function_name") != "unrelatedFunction"

    def test_capture_bounded_on_timeout(self):
        """Capture must fail bounded when no pause event arrives."""
        transport = FakeCDPTransport()
        capture = CDPDebuggerCapture(transport)
        capture.enable()
        capture.set_capture_breakpoint()
        # No paused event queued — will timeout.
        result = capture.capture_once(timeout=0.1)
        assert result.error is not None
        assert result.summary()["captured"] is False


# ---------------------------------------------------------------------------
# Tests: XHR.send payload capture
# ---------------------------------------------------------------------------

class TestXHRSendCapture:
    """Verify payload field shape capture from XMLHttpRequest.send."""

    def test_captures_xhr_send_arguments(self):
        """Must capture the argument shape from XHR.send calls."""
        transport = FakeCDPTransport()
        capture = CDPDebuggerCapture(transport)
        capture.enable()
        capture.set_capture_breakpoint()

        frame = make_call_frame("send")
        frame["this"] = make_remote_object("xhr-1", class_name="XMLHttpRequest")
        transport.queue_paused_event([frame])

        transport.queue_response("Debugger.evaluateOnCallFrame", {
            "result": {
                "type": "object",
                "value": {
                    "argType": "string",
                    "argLength": 512,
                    "fieldNames": [],
                },
            },
        })
        transport.queue_response("Debugger.resume", {})

        result = capture.capture_once()
        assert result.payload_shape is not None
        assert result.payload_shape["arg_type"] == "string"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
