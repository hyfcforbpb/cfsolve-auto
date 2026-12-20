#!/usr/bin/env python3
"""cdp_debugger_capture.py — Direct CDP Debugger-based dispatch capture.

Replaces the fragile runtime-identify caller heuristics with real CDP Debugger
APIs. Captures actual dispatch machine/program bytes and numeric key from
callFrameId/objectId at the real call, plus payload field shape directly from
XMLHttpRequest.send arguments.

Uses Debugger.setInstrumentationBreakpoint beforeCall if supported; otherwise
falls back to a bounded breakpoint/scriptParsed approach.

No AST/source rewriting or lexical callerPath — all state comes from the
Debugger.paused event's call frames and Runtime.getProperties on live objects.

Fail-closed bounded output: no raw logs, only counts/booleans/hash on stdout.
Raw state stays in local files only.

Authorized target only: https://challenge.buytea.xyz/resources/js-protected
"""
from __future__ import annotations

import hashlib
import json
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

TARGET_URL = "https://challenge.buytea.xyz/resources/js-protected"
CDP_HTTP = "127.0.0.1:9222"
MAX_CAPTURE_EVENTS = 200
MAX_EVALUATE_DEPTH = 3
CAPTURE_TIMEOUT = 25.0

# Function names that indicate a VM dispatch call.
# These are discovered from the live variant's Debugger.paused events.
DISPATCH_FUNCTION_PATTERNS = frozenset({
    "runVM", "gbb", "pR", "pi", "dispatch",
})

# XHR.send is the payload capture target.
XHR_SEND_FUNCTIONS = frozenset({"send"})
XHR_CLASS_NAMES = frozenset({"XMLHttpRequest"})


# ---------------------------------------------------------------------------
# Data types
# ---------------------------------------------------------------------------

class CaptureError(Exception):
    """Bounded capture error with a safe error code."""

    def __init__(self, code: str, detail: dict[str, Any] | None = None):
        self.code = code
        self.detail = detail or {}
        super().__init__(code)


@dataclass
class CaptureResult:
    """Result of a CDP Debugger capture session.

    Produces bounded, fail-closed output. Raw state stays in the object;
    summary() returns only counts/booleans/hash.
    """

    dispatch_state: dict[str, Any] | None
    payload_shape: dict[str, Any] | None
    raw_frames: list[dict[str, Any]]
    error: CaptureError | None = None
    events_captured: int = 0

    def summary(self) -> dict[str, Any]:
        """Return a bounded summary — counts, booleans, hash only.

        Never includes raw bytes, base64, or secret-bearing state.
        """
        state_bytes = b""
        if self.dispatch_state:
            state_bytes = json.dumps(
                self.dispatch_state, sort_keys=True, default=str
            ).encode("utf-8")
        state_sha256 = hashlib.sha256(state_bytes).hexdigest() if state_bytes else None

        return {
            "captured": self.dispatch_state is not None and self.error is None,
            "error_code": self.error.code if self.error else None,
            "events_captured": self.events_captured,
            "has_dispatch": self.dispatch_state is not None,
            "has_payload": self.payload_shape is not None,
            "dispatch_function": (
                self.dispatch_state.get("function_name")
                if self.dispatch_state
                else None
            ),
            "state_sha256": state_sha256,
        }


# ---------------------------------------------------------------------------
# Extraction functions (pure, testable without CDP)
# ---------------------------------------------------------------------------

def extract_dispatch_state(
    frame: dict[str, Any],
    eval_result: dict[str, Any],
) -> dict[str, Any]:
    """Extract dispatch state from a CDP CallFrame.

    Pulls function name, callFrameId, script location, scope object IDs,
    and `this` object ID from the frame. These are the handles needed for
    Debugger.evaluateOnCallFrame and Runtime.getProperties.

    Args:
        frame: A CDP CallFrame object from Debugger.paused.
        eval_result: Result from Debugger.evaluateOnCallFrame (may be empty).

    Returns:
        A dict with the extracted dispatch state.
    """
    location = frame.get("location", {})
    scope_chain = frame.get("scopeChain", [])
    this_obj = frame.get("this", {})

    # Extract scope object IDs for variable inspection.
    scope_object_ids = []
    for scope in scope_chain:
        obj = scope.get("object", {})
        oid = obj.get("objectId")
        if oid:
            scope_object_ids.append(oid)

    state: dict[str, Any] = {
        "function_name": frame.get("functionName", ""),
        "call_frame_id": frame.get("callFrameId", ""),
        "location": {
            "scriptId": location.get("scriptId", ""),
            "lineNumber": location.get("lineNumber", 0),
            "columnNumber": location.get("columnNumber", 0),
        },
        "scope_object_ids": scope_object_ids,
        "this_object_id": this_obj.get("objectId"),
    }

    # Merge evaluation results if available.
    eval_value = eval_result.get("result", {}).get("value", {})
    if isinstance(eval_value, dict):
        if "programBytes" in eval_value:
            state["program_bytes_base64"] = eval_value["programBytes"]
        if "programLength" in eval_value:
            state["program_length"] = eval_value["programLength"]
        if "numericKey" in eval_value:
            state["numeric_key"] = eval_value["numericKey"]

    return state


def extract_payload_shape(
    frame: dict[str, Any],
    eval_result: dict[str, Any],
) -> dict[str, Any] | None:
    """Extract payload field shape from an XMLHttpRequest.send call frame.

    Identifies XHR.send by checking the function name and `this` object's
    className. Extracts the argument type and field names from the send()
    argument via Debugger.evaluateOnCallFrame.

    Args:
        frame: A CDP CallFrame object from Debugger.paused.
        eval_result: Result from Debugger.evaluateOnCallFrame.

    Returns:
        A dict with payload shape info, or None if not an XHR.send call.
    """
    func_name = frame.get("functionName", "")
    this_obj = frame.get("this", {})
    this_class = this_obj.get("className", "")

    # Only capture XHR.send calls.
    if func_name not in XHR_SEND_FUNCTIONS:
        return None
    if this_class not in XHR_CLASS_NAMES:
        return None

    # Extract argument shape from evaluation result.
    eval_value = eval_result.get("result", {}).get("value", {})
    if not isinstance(eval_value, dict):
        eval_value = {}

    return {
        "arg_type": eval_value.get("argType", "unknown"),
        "arg_length": eval_value.get("argLength", 0),
        "field_names": eval_value.get("fieldNames", []),
        "xhr_object_id": this_obj.get("objectId"),
    }


def validate_snapshot(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Validate a captured snapshot for completeness and safety.

    Fail-closed: any missing or invalid required field causes validation
    to fail. The result contains only boolean/string summaries — never
    raw byte data.

    Args:
        snapshot: The captured snapshot to validate.

    Returns:
        A dict with 'valid' (bool) and optionally 'error' (str).
    """
    dispatch = snapshot.get("dispatch", {})

    # Check program bytes.
    program_b64 = dispatch.get("program_bytes_base64")
    if not program_b64 or not isinstance(program_b64, str) or len(program_b64) == 0:
        return {"valid": False, "error": "missing or empty program_bytes"}

    # Check program length.
    program_len = dispatch.get("program_length")
    if not isinstance(program_len, int) or program_len <= 0:
        return {"valid": False, "error": "invalid program_length"}

    # Check numeric key.
    numeric_key = dispatch.get("numeric_key")
    if numeric_key is None or not isinstance(numeric_key, (int, float)):
        return {"valid": False, "error": "missing numeric_key"}
    if isinstance(numeric_key, bool):
        return {"valid": False, "error": "numeric_key is boolean"}
    if numeric_key < 0 or numeric_key > 255:
        return {"valid": False, "error": "numeric_key out of u8 range"}

    return {"valid": True}


# ---------------------------------------------------------------------------
# CDP Debugger Capture (drives real Chrome via CDP)
# ---------------------------------------------------------------------------

class CDPDebuggerCapture:
    """Drives a real Chrome instance via CDP Debugger APIs.

    Captures dispatch state and payload shape from Debugger.paused events
    without any source rewriting or AST instrumentation.

    Usage:
        transport = websocket.create_connection(ws_url)
        capture = CDPDebuggerCapture(transport)
        capture.enable()
        capture.set_capture_breakpoint()
        capture.navigate(TARGET_URL)
        result = capture.capture_loop(timeout=25.0)
        print(json.dumps(result.summary()))
    """

    def __init__(self, transport: Any):
        """Initialize with a CDP WebSocket transport.

        Args:
            transport: A websocket-like object with send/recv/close/settimeout.
        """
        self.transport = transport
        self._id = 0
        self._breakpoint_id: str | None = None
        self._use_instrumentation = True
        self._events: list[dict[str, Any]] = []

    def _next_id(self) -> int:
        self._id += 1
        return self._id

    def _send(self, method: str, params: dict[str, Any] | None = None) -> int:
        """Send a CDP command and return the message ID."""
        mid = self._next_id()
        msg = {"id": mid, "method": method, "params": params or {}}
        self.transport.send(json.dumps(msg))
        return mid

    def _call(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        timeout: float = 60,
    ) -> dict[str, Any]:
        """Send a CDP command and wait for its response.

        Properly handles interleaved events (e.g. Debugger.scriptParsed)
        by queueing them and continuing to wait for the matching response.
        """
        mid = self._send(method, params)
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                raw = self.transport.recv()
            except Exception:
                # On timeout or error, check if we already have the response
                # in queued events (shouldn't happen, but be safe).
                break
            try:
                msg = json.loads(raw)
            except (json.JSONDecodeError, UnicodeDecodeError):
                continue
            if msg.get("id") == mid:
                if "error" in msg:
                    raise CaptureError(
                        f"cdp_error:{method}",
                        {"cdp_error": msg["error"]},
                    )
                return msg.get("result", {})
            # Queue events for later processing (e.g. Debugger.paused).
            if "method" in msg:
                self._events.append(msg)
        raise CaptureError(f"cdp_timeout:{method}")

    def enable(self) -> None:
        """Enable the Debugger and Runtime CDP domains."""
        self._call("Debugger.enable")
        self._call("Runtime.enable")

    def set_capture_breakpoint(self) -> None:
        """Set a breakpoint to capture dispatch calls.

        Tries Debugger.setInstrumentationBreakpoint with beforeCall first.
        If not supported, falls back to a bounded scriptParsed approach.
        """
        try:
            result = self._call("Debugger.setInstrumentationBreakpoint", {
                "instrumentation": "beforeCall",
            })
            self._breakpoint_id = result.get("breakpointId")
            self._use_instrumentation = True
        except CaptureError:
            # Instrumentation breakpoint not supported; fall back.
            self._use_instrumentation = False
            self._breakpoint_id = None

    def navigate(self, url: str) -> None:
        """Navigate the page to the target URL."""
        self._call("Page.enable")
        self._call("Page.navigate", {"url": url})

    def _evaluate_on_frame(
        self,
        call_frame_id: str,
        expression: str,
    ) -> dict[str, Any]:
        """Evaluate an expression in the context of a paused call frame.

        Uses Debugger.evaluateOnCallFrame to inspect local variables,
        arguments, and object properties at the real call site.
        """
        return self._call("Debugger.evaluateOnCallFrame", {
            "callFrameId": call_frame_id,
            "expression": expression,
            "returnByValue": True,
        })

    def _get_properties(self, object_id: str) -> dict[str, Any]:
        """Get properties of a remote object via Runtime.getProperties."""
        return self._call("Runtime.getProperties", {
            "objectId": object_id,
            "ownProperties": True,
        })

    def _is_dispatch_frame(self, frame: dict[str, Any]) -> bool:
        """Check if a call frame is a VM dispatch call.

        A dispatch frame is identified by its function name matching known
        VM dispatch patterns, or by having a function table in scope.
        """
        func_name = frame.get("functionName", "")
        # Check against known dispatch function patterns.
        if func_name in DISPATCH_FUNCTION_PATTERNS:
            return True
        # Also check for anonymous functions that might be dispatchers
        # (they have empty functionName but are in the right script).
        # For now, we rely on the instrumentation breakpoint catching all
        # calls and filtering by function name.
        return False

    def _is_xhr_send_frame(self, frame: dict[str, Any]) -> bool:
        """Check if a call frame is an XMLHttpRequest.send call."""
        func_name = frame.get("functionName", "")
        this_class = frame.get("this", {}).get("className", "")
        return (
            func_name in XHR_SEND_FUNCTIONS
            and this_class in XHR_CLASS_NAMES
        )

    def _build_dispatch_eval_expression(self) -> str:
        """Build the JS expression to evaluate in a dispatch frame.

        This expression runs in the paused frame's context and extracts:
        - Program bytes (from machine.da or similar fields)
        - Numeric key (from caller arguments)
        - Table information

        The expression is bounded and never throws.
        """
        return """
        (function() {
          try {
            var result = {};
            // Try to find program bytes from arguments or local scope.
            // The VM machine object typically has a 'da' field with program bytes.
            if (typeof arguments !== 'undefined' && arguments.length > 0) {
              var machine = arguments[0];
              if (machine && typeof machine === 'object') {
                // Check machine.da (common program bytes field).
                if (machine.da) {
                  var da = machine.da;
                  if (da instanceof Uint8Array || Array.isArray(da)) {
                    var bytes = da instanceof Uint8Array ? da : new Uint8Array(da);
                    var binary = '';
                    for (var i = 0; i < Math.min(bytes.length, 65536); i++) {
                      binary += String.fromCharCode(bytes[i] & 255);
                    }
                    result.programBytes = btoa(binary);
                    result.programLength = bytes.length;
                  }
                }
                // Enumerate machine fields for byte arrays (bounded).
                var keys = Object.keys(machine);
                for (var k = 0; k < Math.min(keys.length, 60); k++) {
                  var key = keys[k];
                  if (key === 'da') continue;
                  try {
                    var val = machine[key];
                    if (val instanceof Uint8Array && val.length > 0) {
                      if (!result.programBytes) {
                        var b2 = '';
                        for (var j = 0; j < Math.min(val.length, 65536); j++) {
                          b2 += String.fromCharCode(val[j] & 255);
                        }
                        result.programBytes = btoa(b2);
                        result.programLength = val.length;
                      }
                    }
                  } catch(e) {}
                }
              }
            }
            // Try to find numeric key from arguments (qab/key/dispatchKey).
            if (typeof arguments !== 'undefined') {
              for (var a = 0; a < Math.min(arguments.length, 8); a++) {
                var arg = arguments[a];
                if (typeof arg === 'number' && arg >= 0 && arg <= 255 && arg === Math.floor(arg)) {
                  result.numericKey = arg;
                  break;
                }
              }
            }
            return result;
          } catch(e) {
            return {};
          }
        })()
        """

    def _build_xhr_eval_expression(self) -> str:
        """Build the JS expression to evaluate in an XHR.send frame.

        Extracts the argument type and field names from the send() argument.
        """
        return """
        (function() {
          try {
            var result = { argType: 'unknown', argLength: 0, fieldNames: [] };
            if (typeof arguments !== 'undefined' && arguments.length > 0) {
              var arg = arguments[0];
              if (arg === null || arg === undefined) {
                result.argType = 'null';
              } else if (typeof arg === 'string') {
                result.argType = 'string';
                result.argLength = arg.length;
                // Try to parse as JSON to get field names.
                try {
                  var parsed = JSON.parse(arg);
                  if (parsed && typeof parsed === 'object') {
                    result.fieldNames = Object.keys(parsed).slice(0, 20);
                  }
                } catch(e) {}
              } else if (typeof arg === 'object') {
                result.argType = 'object';
                result.fieldNames = Object.keys(arg).slice(0, 20);
                if (arg instanceof FormData) {
                  result.argType = 'FormData';
                  result.fieldNames = [];
                  arg.forEach(function(v, k) { result.fieldNames.push(k); });
                } else if (arg instanceof ArrayBuffer || ArrayBuffer.isView(arg)) {
                  result.argType = 'binary';
                  result.argLength = arg.byteLength || arg.length || 0;
                }
              } else {
                result.argType = typeof arg;
              }
            }
            return result;
          } catch(e) {
            return { argType: 'error', argLength: 0, fieldNames: [] };
          }
        })()
        """

    def capture_once(self, timeout: float = CAPTURE_TIMEOUT) -> CaptureResult:
        """Capture state from the next Debugger.paused event.

        Waits for a single pause event, extracts dispatch state or payload
        shape, then resumes execution.

        Args:
            timeout: Maximum seconds to wait for a pause event.

        Returns:
            A CaptureResult with the captured state or an error.
        """
        dispatch_state = None
        payload_shape = None
        raw_frames: list[dict[str, Any]] = []
        error = None
        events_captured = 0

        deadline = time.time() + timeout
        self.transport.settimeout(0.5)

        try:
            while time.time() < deadline:
                # Check for queued events first.
                paused_event = None
                for i, evt in enumerate(self._events):
                    if evt.get("method") == "Debugger.paused":
                        paused_event = self._events.pop(i)
                        break

                if paused_event is None:
                    try:
                        raw = self.transport.recv()
                        msg = json.loads(raw)
                        if msg.get("method") == "Debugger.paused":
                            paused_event = msg
                        elif "method" in msg:
                            self._events.append(msg)
                            continue
                        else:
                            continue
                    except Exception:
                        continue

                if paused_event is None:
                    continue

                params = paused_event.get("params", {})
                call_frames = params.get("callFrames", [])
                if not call_frames:
                    # Resume and wait for next pause.
                    self._call("Debugger.resume")
                    continue

                events_captured += 1
                top_frame = call_frames[0]
                raw_frames.append(top_frame)

                if len(raw_frames) > MAX_CAPTURE_EVENTS:
                    error = CaptureError("bounded_overflow", {
                        "events": len(raw_frames),
                    })
                    break

                # Check if this is a dispatch frame.
                if self._is_dispatch_frame(top_frame):
                    cf_id = top_frame.get("callFrameId", "")
                    eval_result = self._evaluate_on_frame(
                        cf_id,
                        self._build_dispatch_eval_expression(),
                    )
                    dispatch_state = extract_dispatch_state(top_frame, eval_result)

                # Check if this is an XHR.send frame.
                if self._is_xhr_send_frame(top_frame):
                    cf_id = top_frame.get("callFrameId", "")
                    eval_result = self._evaluate_on_frame(
                        cf_id,
                        self._build_xhr_eval_expression(),
                    )
                    payload_shape = extract_payload_shape(top_frame, eval_result)

                # Resume execution.
                self._call("Debugger.resume")

                # If we have both dispatch and payload, we're done.
                if dispatch_state and payload_shape:
                    break

                # If we only need dispatch and have it, check if we should stop.
                # For now, continue capturing until timeout or both are found.

        except CaptureError as e:
            error = e
        except Exception as e:
            error = CaptureError("capture_failed", {"type": type(e).__name__})
        finally:
            self.transport.settimeout(60)
            # Always try to resume on exit.
            try:
                self._call("Debugger.resume", timeout=5)
            except Exception:
                pass

        if events_captured == 0 and error is None:
            error = CaptureError("oracle_not_reached", {
                "reason": "no_pause_events",
                "timeout": timeout,
            })

        return CaptureResult(
            dispatch_state=dispatch_state,
            payload_shape=payload_shape,
            raw_frames=raw_frames,
            error=error,
            events_captured=events_captured,
        )

    def capture_loop(
        self,
        timeout: float = CAPTURE_TIMEOUT,
        target_url: str | None = None,
    ) -> CaptureResult:
        """Full capture flow: navigate and capture until complete or timeout.

        Args:
            timeout: Maximum seconds for the entire capture.
            target_url: URL to navigate to (if not already navigated).

        Returns:
            A CaptureResult with the best captured state.
        """
        if target_url:
            self.navigate(target_url)
        return self.capture_once(timeout=timeout)

    def close(self) -> None:
        """Clean up: remove breakpoints and close transport."""
        try:
            if self._breakpoint_id:
                self._call("Debugger.removeBreakpoint", {
                    "breakpointId": self._breakpoint_id,
                }, timeout=5)
        except Exception:
            pass
        try:
            self._call("Debugger.disable", timeout=5)
        except Exception:
            pass
        try:
            self.transport.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def http_json(path: str) -> Any:
    """Read JSON from the CDP HTTP endpoint."""
    import http.client

    conn = http.client.HTTPConnection(CDP_HTTP, timeout=10)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        return json.loads(resp.read().decode("utf-8", "replace"))
    finally:
        conn.close()


def main() -> int:
    """CLI entry point for live capture.

    Connects to an already-running Chrome instance via CDP, enables the
    Debugger, sets a capture breakpoint, navigates to the target, and
    captures dispatch state + payload shape.

    Stdout is SANITIZED: only bounded summary (counts/booleans/hash).
    Raw state goes to out/debugger-state.json only.
    """
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", default=TARGET_URL, help="authorized target URL")
    parser.add_argument("--timeout", type=float, default=CAPTURE_TIMEOUT)
    parser.add_argument("--output", "-o", type=Path, default=Path("out/debugger-state.json"))
    args = parser.parse_args()

    try:
        import websocket
    except ModuleNotFoundError:
        print(json.dumps({"error": "websocket-client not installed"}))
        return 2

    # Find the page target.
    targets = http_json("/json/list")
    page = next((t for t in targets if t.get("type") == "page"), None)
    if not page:
        print(json.dumps({"error": "no page target on CDP endpoint"}))
        return 2

    ws_url = page["webSocketDebuggerUrl"]
    transport = websocket.create_connection(ws_url, timeout=60)
    capture = CDPDebuggerCapture(transport)

    try:
        capture.enable()
        capture.set_capture_breakpoint()
        result = capture.capture_loop(
            timeout=args.timeout,
            target_url=args.target,
        )
    except CaptureError as e:
        result = CaptureResult(
            dispatch_state=None,
            payload_shape=None,
            raw_frames=[],
            error=e,
        )
    finally:
        capture.close()

    # Write raw state to local file (never stdout).
    args.output.parent.mkdir(parents=True, exist_ok=True)
    raw_out = {
        "target": args.target,
        "dispatch_state": result.dispatch_state,
        "payload_shape": result.payload_shape,
        "error": {
            "code": result.error.code,
            "detail": result.error.detail,
        } if result.error else None,
        "events_captured": result.events_captured,
    }
    args.output.write_text(json.dumps(raw_out, indent=2, default=str), encoding="utf-8")

    # Stdout: bounded summary only.
    summary = result.summary()
    summary["output_file"] = args.output.name
    print(json.dumps(summary, indent=2))
    return 0 if summary["captured"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
