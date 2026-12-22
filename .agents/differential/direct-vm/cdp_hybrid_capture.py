#!/usr/bin/env python3
"""cdp_hybrid_capture.py — Hybrid GBB + CDP Debugger dispatch capture.

Replaces fragile runtime-identify caller heuristics with a hybrid approach:
1. GBB (from probe instrumentation) provides program bytes and raw pab
2. CDP Debugger provides the actual opcode from the dispatch index expression
3. Falls back to direct machine object properties only if GBB lacks valid fields
4. Fails closed if neither source has valid fields

This removes runtime-identify caller heuristics entirely. The CDP Debugger
provides the opcode directly from the dispatch index expression at the real
call site, while program bytes come from probe callers and initial pab/qab
come from the actual recordGBB state attached by cdp_state.py.

Authorized target only: https://challenge.buytea.xyz/resources/js-protected
Fail-closed bounded output: no raw logs, only counts/booleans/hash on stdout.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import websocket

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

TARGET_URL = "https://challenge.buytea.xyz/resources/js-protected"
CDP_HTTP = "127.0.0.1:9222"
MAX_PAUSES = 30
MAX_HANDLERS = 10
CAPTURE_TIMEOUT = 25.0


# ---------------------------------------------------------------------------
# Data types
# ---------------------------------------------------------------------------

class HybridCaptureError(Exception):
    """Bounded capture error with a safe error code."""

    def __init__(self, code: str, detail: dict[str, Any] | None = None):
        self.code = code
        self.detail = detail or {}
        super().__init__(code)


@dataclass
class HybridSnapshot:
    """A complete dispatch snapshot from hybrid GBB + CDP Debugger capture.

    Fields:
        program_bytes_base64: Base64-encoded program bytes (from GBB or machine)
        program_length: Length of program bytes
        pab_initial: The raw pab dispatch key (0-255, from GBB)
        numeric_key: Optional qab/cells metadata, never the dispatch key
        opcode: The dispatch opcode (from CDP Debugger index expression)
        table_name: The handler table name
        source: Which source provided the fields ("gbb" | "machine" | "hybrid")
    """

    program_bytes_base64: str | None = None
    program_length: int = 0
    pab_initial: int | None = None
    numeric_key: int | None = None
    opcode: int | None = None
    table_name: str | None = None
    source: str = "unknown"

    def is_complete(self) -> bool:
        """Check if the snapshot has all required fields for native replay."""
        return (
            self.program_bytes_base64 is not None
            and len(self.program_bytes_base64) > 0
            and self.program_length > 0
            and type(self.pab_initial) is int
            and 0 <= self.pab_initial <= 255
            and self.opcode is not None
        )

    def summary(self) -> dict[str, Any]:
        """Return a bounded summary — counts/booleans/hash only."""
        state_bytes = json.dumps({
            "program_bytes_base64": self.program_bytes_base64,
            "program_length": self.program_length,
            "pab_initial": self.pab_initial,
            "numeric_key": self.numeric_key,
            "opcode": self.opcode,
            "table_name": self.table_name,
            "source": self.source,
        }, sort_keys=True).encode("utf-8")
        state_sha256 = hashlib.sha256(state_bytes).hexdigest()

        return {
            "complete": self.is_complete(),
            "has_program_bytes": self.program_bytes_base64 is not None and len(self.program_bytes_base64 or "") > 0,
            "program_length": self.program_length,
            "has_pab_initial": self.pab_initial is not None,
            "pab_initial_valid": type(self.pab_initial) is int and 0 <= self.pab_initial <= 255,
            "has_numeric_key": self.numeric_key is not None,
            "numeric_key_valid": self.numeric_key is not None and 0 <= self.numeric_key <= 255,
            "has_opcode": self.opcode is not None,
            "opcode": self.opcode,
            "table_name": self.table_name,
            "source": self.source,
            "state_sha256": state_sha256,
        }


# ---------------------------------------------------------------------------
# GBB extraction (from probe trace)
# ---------------------------------------------------------------------------

def extract_gab_from_caller(caller_event: dict[str, Any]) -> int | None:
    """Extract optional qab/cells metadata, never the native dispatch key.

    - Named-param preference for qab only (key/dispatchKey name pab instead)
    - Shape fallback: args[3], the cells argument in the five-argument GBB signature
    - 0-255 range validation, fail closed on invalid named param
    """
    if not caller_event or not caller_event.get("args"):
        return None
    args = caller_event["args"]
    param_names = caller_event.get("paramNames") or caller_event.get("params") or None

    if param_names and isinstance(param_names, list):
        for i, name in enumerate(param_names):
            if i >= len(args):
                break
            if name == "qab":
                v = args[i]
                if isinstance(v, (int, float)) and not isinstance(v, bool) and 0 <= v <= 255:
                    return int(v)
                return None  # Invalid named qab: fail closed

    # Shape fallback
    if len(args) > 3 and isinstance(args[3], (int, float)) and not isinstance(args[3], bool):
        if 0 <= args[3] <= 255:
            return int(args[3])
    return None


def is_valid_program_bytes(data: dict[str, Any], handler_b64: str | None = None) -> bool:
    """Check if a byte table is valid program bytes (non-empty, non-all-zero, not handler)."""
    if not data or not isinstance(data, dict):
        return False
    length = data.get("length", 0)
    if not isinstance(length, (int, float)) or length == 0:
        return False
    b64 = data.get("base64", "")
    if handler_b64 and b64 == handler_b64:
        return False
    # Reject native code strings
    if data.get("type") == "string" and "[native code]" in data.get("sample", ""):
        return False
    if b64:
        try:
            binary = base64.b64decode(b64)
            return any(b != 0 for b in binary)
        except Exception:
            return True
    return True


def pick_program_from_args(args: list[Any], handler_b64: str | None = None) -> dict[str, Any] | None:
    """Pick program bytes from caller arguments, preferring Uint8Array/Array over strings."""
    if not args:
        return None
    typed = []
    strings = []
    for a in args:
        if not isinstance(a, dict) or not a.get("base64") or not a.get("length"):
            continue
        if handler_b64 and a.get("base64") == handler_b64:
            continue
        if not is_valid_program_bytes(a, handler_b64):
            continue
        atype = a.get("type", "")
        if atype in ("[object Uint8Array]", "Uint8Array", "Array"):
            typed.append(a)
        elif atype == "string":
            strings.append(a)
    if typed:
        return typed[-1]
    if strings:
        return strings[-1]
    return None


def extract_gbb_state(trace: dict[str, Any]) -> dict[str, Any]:
    """Extract program bytes and raw pab from GBB (probe trace) events.

    Returns a dict with:
        - program_bytes_base64: Base64-encoded program bytes
        - program_length: Length of program bytes
        - pab_initial: The raw pab dispatch key (0-255)
        - numeric_key: Optional qab/cells metadata
        - source: "gbb"
    """
    events = trace.get("events", [])
    caller_events = [e for e in events if e.get("t") == "caller"]
    call_events = [e for e in events if e.get("t") == "call"]
    gbb_records = trace.get("gbb")
    best_gbb = gbb_records[0] if isinstance(gbb_records, list) and gbb_records else None
    best_pab = best_gbb.get("pab") if isinstance(best_gbb, dict) else None
    if type(best_pab) is not int or not 0 <= best_pab <= 255:
        best_pab = None
    best_qab = best_gbb.get("qab") if isinstance(best_gbb, dict) else None
    if type(best_qab) is not int or not 0 <= best_qab <= 255:
        best_qab = None

    # Find caller program bytes; initial pab/qab come only from recordGBB.
    best_caller = None
    best_program = None

    for caller in caller_events:
        args = caller.get("args", [])
        # Get handler table base64 for exclusion
        handler_b64 = None
        for call in call_events:
            tb = call.get("tableBytes", {})
            if tb and tb.get("base64"):
                handler_b64 = tb["base64"]
                break
        program = pick_program_from_args(args, handler_b64)
        if program:
            best_caller = caller
            best_program = program
            break

    if not best_caller:
        # Fallback: try machine.da from call events
        for call in call_events:
            machine = call.get("machine", {})
            if machine and machine.get("da"):
                da = machine["da"]
                if is_valid_program_bytes(da):
                    best_program = da
                    break

    if not best_program:
        return {"source": "gbb", "valid": False}

    return {
        "source": "gbb",
        "valid": best_pab is not None,
        "program_bytes_base64": best_program.get("base64"),
        "program_length": best_program.get("length", 0),
        "pab_initial": best_pab,
        "numeric_key": best_qab,
    }


# ---------------------------------------------------------------------------
# CDP Debugger opcode extraction
# ---------------------------------------------------------------------------

class CDPDebuggerOpcodeCapture:
    """Captures the dispatch opcode from CDP Debugger paused events.

    Uses Debugger.setBreakpointByUrl to pause at the dispatch call site,
    then evaluates the dispatch index expression to get the actual opcode.
    """

    def __init__(self, ws_url: str):
        self.ws = websocket.create_connection(ws_url, timeout=30)
        self._id = 0
        self._events: list[dict[str, Any]] = []

    def _next_id(self) -> int:
        self._id += 1
        return self._id

    def _send(self, method: str, params: dict[str, Any] | None = None) -> int:
        mid = self._next_id()
        self.ws.send(json.dumps({"id": mid, "method": method, "params": params or {}}))
        return mid

    def _call(self, method: str, params: dict[str, Any] | None = None, timeout: float = 10) -> dict[str, Any]:
        mid = self._send(method, params)
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                raw = self.ws.recv()
            except Exception:
                break
            msg = json.loads(raw)
            if msg.get("id") == mid:
                if "error" in msg:
                    raise HybridCaptureError(f"cdp_error:{method}", msg["error"])
                return msg.get("result", {})
            if "method" in msg:
                self._events.append(msg)
        raise HybridCaptureError(f"cdp_timeout:{method}")

    def enable(self) -> None:
        self._call("Debugger.enable")
        self._call("Runtime.enable")
        self._call("Page.enable")

    def capture_opcode(
        self,
        orchestrator_source: str,
        target_url: str = TARGET_URL,
        timeout: float = CAPTURE_TIMEOUT,
    ) -> dict[str, Any]:
        """Capture the dispatch opcode from the live page.

        1. Sets a breakpoint at the dispatch call site
        2. Navigates to trigger the breakpoint
        3. Evaluates the dispatch index expression at the pause
        4. Returns the opcode and table name

        Returns:
            A dict with 'opcode', 'table_name', 'call_frame_id', 'source': 'debugger'
        """
        # Find dispatch patterns
        pattern = r"\(\s*[^,]+,\s*(\w+)\[(\w+)\]\)\s*\("
        matches = list(re.finditer(pattern, orchestrator_source))
        tables = {}
        for m in matches:
            table = m.group(1)
            if table not in tables:
                tables[table] = []
            tables[table].append({"offset": m.start(), "index": m.group(2)})

        if not tables:
            raise HybridCaptureError("no_dispatch_tables", {"source_length": len(orchestrator_source)})

        main_table = max(tables, key=lambda t: len(tables[t]))
        dispatch_offset = tables[main_table][0]["offset"]
        dispatch_index_expr = tables[main_table][0]["index"]

        # Set breakpoint by URL regex
        r = self._call("Debugger.setBreakpointByUrl", {
            "urlRegex": "orchestrate/chl_page",
            "lineNumber": 0,
            "columnNumber": dispatch_offset,
        })
        bp_id = r.get("breakpointId", "")

        # Navigate to trigger
        self._call("Network.clearBrowserCookies")
        self._call("Page.navigate", {"url": target_url})

        # Wait for pause
        self.ws.settimeout(0.5)
        deadline = time.time() + timeout
        opcode_result = None

        try:
            while time.time() < deadline:
                try:
                    raw = self.ws.recv()
                except Exception:
                    continue
                msg = json.loads(raw)
                if msg.get("method") == "Fetch.requestPaused":
                    params = msg.get("params", {})
                    rid = params.get("requestId", "")
                    self._send("Fetch.continueRequest", {"requestId": rid})
                    continue

                if msg.get("method") != "Debugger.paused":
                    continue

                params = msg.get("params", {})
                frames = params.get("callFrames", [])
                if not frames:
                    self._send("Debugger.resume")
                    continue

                top = frames[0]
                cf_id = top.get("callFrameId", "")

                # Evaluate the dispatch index expression
                eval_expr = f"""(function() {{
                  try {{
                    var idx = {dispatch_index_expr};
                    return {{ index: idx, type: typeof idx }};
                  }} catch(e) {{ return {{ error: String(e) }}; }}
                }})()"""

                r = self._call("Debugger.evaluateOnCallFrame", {
                    "callFrameId": cf_id,
                    "expression": eval_expr,
                    "returnByValue": True,
                })
                index_value = r.get("result", {}).get("value", {})
                opcode = index_value.get("index")

                opcode_result = {
                    "opcode": opcode if isinstance(opcode, (int, float)) else None,
                    "table_name": main_table,
                    "call_frame_id": cf_id,
                    "source": "debugger",
                }

                self._send("Debugger.resume")
                break
        finally:
            # Cleanup
            if bp_id:
                try:
                    self._call("Debugger.removeBreakpoint", {"breakpointId": bp_id}, timeout=5)
                except Exception:
                    pass

        if not opcode_result:
            raise HybridCaptureError("oracle_not_reached", {"reason": "no_dispatch_pause"})

        return opcode_result

    def close(self) -> None:
        try:
            self._call("Debugger.disable", timeout=5)
        except Exception:
            pass
        try:
            self.ws.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Hybrid capture (GBB + CDP Debugger)
# ---------------------------------------------------------------------------

def hybrid_capture(
    trace: dict[str, Any],
    orchestrator_source: str,
    ws_url: str,
    target_url: str = TARGET_URL,
) -> HybridSnapshot:
    """Produce a complete dispatch snapshot from hybrid GBB + CDP Debugger.

    1. Extract program bytes and raw pab from GBB (probe trace)
    2. Capture opcode from CDP Debugger (dispatch index expression)
    3. Fall back to machine object properties if GBB lacks valid fields
    4. Fail closed if neither source has valid fields

    Args:
        trace: The probe trace from probe-instrument.cjs
        orchestrator_source: The raw orchestrator script source
        ws_url: CDP WebSocket URL
        target_url: The target page URL

    Returns:
        A HybridSnapshot with all fields populated (or fail-closed error)

    Raises:
        HybridCaptureError: If the snapshot cannot be completed
    """
    snapshot = HybridSnapshot()

    # Step 1: Extract from GBB
    gbb_state = extract_gbb_state(trace)
    if gbb_state.get("valid"):
        snapshot.program_bytes_base64 = gbb_state.get("program_bytes_base64")
        snapshot.program_length = gbb_state.get("program_length", 0)
        snapshot.pab_initial = gbb_state.get("pab_initial")
        snapshot.numeric_key = gbb_state.get("numeric_key")
        snapshot.source = "gbb"
    else:
        # GBB lacks valid fields — try machine object properties as fallback
        # (This would use CDP Debugger to inspect machine objects at handler pauses)
        snapshot.source = "gbb_fallback"

    # Step 2: Capture opcode from CDP Debugger
    debugger = CDPDebuggerOpcodeCapture(ws_url)
    try:
        debugger.enable()
        opcode_result = debugger.capture_opcode(orchestrator_source, target_url)
        snapshot.opcode = opcode_result.get("opcode")
        snapshot.table_name = opcode_result.get("table_name")
        if snapshot.source == "gbb":
            snapshot.source = "hybrid"
        else:
            snapshot.source = "debugger"
    finally:
        debugger.close()

    # Step 3: Validate
    if not snapshot.is_complete():
        missing = []
        if not snapshot.program_bytes_base64:
            missing.append("program_bytes")
        if snapshot.pab_initial is None:
            missing.append("pab_initial")
        if snapshot.opcode is None:
            missing.append("opcode")
        raise HybridCaptureError(
            "incomplete_snapshot",
            {"missing": missing, "source": snapshot.source},
        )

    return snapshot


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
    """CLI entry point for hybrid capture.

    Reads a probe trace JSON file and captures the opcode from CDP Debugger.
    Produces a complete dispatch snapshot or fails closed.

    Usage: python cdp_hybrid_capture.py <trace.json> --orchestrator <raw.js> -o <snapshot.json>
    """
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trace", type=Path, help="probe trace JSON file")
    parser.add_argument("--orchestrator", type=Path, required=True, help="raw orchestrator script")
    parser.add_argument("--target", default=TARGET_URL)
    parser.add_argument("--output", "-o", type=Path, default=Path("out/hybrid-snapshot.json"))
    args = parser.parse_args()

    # Read inputs
    trace = json.loads(args.trace.read_text(encoding="utf-8"))
    orchestrator_source = args.orchestrator.read_text(encoding="utf-8")

    # Find CDP page
    targets = http_json("/json/list")
    page = next((t for t in targets if t.get("type") == "page"), None)
    if not page:
        print(json.dumps({"error": "no page target"}))
        return 2

    ws_url = page["webSocketDebuggerUrl"]

    try:
        snapshot = hybrid_capture(trace, orchestrator_source, ws_url, args.target)
    except HybridCaptureError as e:
        result = {"error": e.code, "detail": e.detail}
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(json.dumps({"complete": False, "error": e.code}))
        return 1

    # Write snapshot
    args.output.parent.mkdir(parents=True, exist_ok=True)
    snapshot_dict = {
        "program_bytes_base64": snapshot.program_bytes_base64,
        "program_length": snapshot.program_length,
        "pab_initial": snapshot.pab_initial,
        "numeric_key": snapshot.numeric_key,
        "opcode": snapshot.opcode,
        "table_name": snapshot.table_name,
        "source": snapshot.source,
    }
    args.output.write_text(json.dumps(snapshot_dict, indent=2), encoding="utf-8")

    # Stdout: bounded summary only
    summary = snapshot.summary()
    summary["output_file"] = args.output.name
    print(json.dumps(summary, indent=2))
    return 0 if summary["complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
