#!/usr/bin/env python3
"""cdp_hybrid_v3.py — Corrected hybrid GBB + CDP Debugger dispatch capture.

Fixes from v2:
1. pick_program_from_args rejects arbitrary strings for hybrid (typed-array only)
2. wH dispatch uses literal constant indices — opcode read from source, not evaluated
3. table_name comes from GBB (wH), not fabricated from orchestrator analysis
4. Regression tests reject token strings and require typed bytes

The real VM dispatch table is wH (4038 calls, 40 unique opcodes).
The real GBB entry is tV (site=198599) with:
  - arg[1]: Uint8Array(40888) program bytes
  - arg[2]: PC (changes across dispatches)
  - arg[3]: key (changes across dispatches)
  - arg[4]: legacy qab metadata (not the initial dispatch key)

wH dispatch uses literal constant indices in the orchestrator source:
  (prefix, wH[206])(machine) — opcode 206 is a source constant
  (prefix, wH[81])(machine)  — opcode 81 is a source constant
  etc.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import websocket

TARGET_URL = "https://challenge.buytea.xyz/resources/js-protected"
CDP_HTTP = "127.0.0.1:9222"
CAPTURE_TIMEOUT = 25.0


class HybridV3Error(Exception):
    """Bounded capture error with a safe error code."""

    def __init__(self, code: str, detail: dict[str, Any] | None = None):
        self.code = code
        self.detail = detail or {}
        super().__init__(code)


@dataclass
class CorrectedSnapshot:
    """A corrected dispatch snapshot from hybrid GBB + CDP Debugger capture."""

    program_bytes_base64: str | None = None
    program_length: int = 0
    pab_initial: int | None = None
    numeric_key: int | None = None
    opcode: int | None = None
    table_name: str | None = None
    gbb_caller_name: str | None = None
    gbb_site: int | None = None
    pc_transitions: list[int] | None = None
    key_transitions: list[int] | None = None
    source: str = "unknown"

    def is_complete(self) -> bool:
        """Check if the snapshot has all required fields for native replay."""
        return (
            self.program_bytes_base64 is not None
            and len(self.program_bytes_base64) > 0
            and self.program_length > 100  # Real program is large
            and type(self.pab_initial) is int
            and 0 <= self.pab_initial <= 255
            and self.opcode is not None
            and self.gbb_caller_name is not None
        )

    def has_pc_transitions(self) -> bool:
        return self.pc_transitions is not None and len(self.pc_transitions) > 0

    def has_key_transitions(self) -> bool:
        return self.key_transitions is not None and len(self.key_transitions) > 0

    def summary(self) -> dict[str, Any]:
        state_bytes = json.dumps({
            "program_length": self.program_length,
            "pab_initial": self.pab_initial,
            "numeric_key": self.numeric_key,
            "opcode": self.opcode,
            "table_name": self.table_name,
            "gbb_caller_name": self.gbb_caller_name,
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
            "gbb_caller_name": self.gbb_caller_name,
            "gbb_site": self.gbb_site,
            "has_pc_transitions": self.has_pc_transitions(),
            "pc_transition_count": len(self.pc_transitions) if self.pc_transitions else 0,
            "has_key_transitions": self.has_key_transitions(),
            "key_transition_count": len(self.key_transitions) if self.key_transitions else 0,
            "source": self.source,
            "state_sha256": state_sha256,
        }


def is_valid_typed_program_bytes(data: dict[str, Any], handler_b64: str | None = None) -> bool:
    """Check if a byte table is valid program bytes (typed-array only, non-empty, non-all-zero).

    Rejects arbitrary strings — only accepts typed arrays (Uint8Array, Array).
    """
    if not data or not isinstance(data, dict):
        return False
    length = data.get("length", 0)
    if not isinstance(length, (int, float)) or length == 0:
        return False
    b64 = data.get("base64", "")
    if handler_b64 and b64 == handler_b64:
        return False
    # Only accept typed arrays, not strings
    atype = data.get("type", "")
    if atype == "string":
        return False  # Reject arbitrary strings for hybrid
    if atype not in ("[object Uint8Array]", "Uint8Array", "Array", "ArrayBuffer"):
        return False
    if b64:
        try:
            binary = base64.b64decode(b64)
            return any(b != 0 for b in binary)
        except Exception:
            return True
    return True


def pick_typed_program_from_args(args: list[Any], handler_b64: str | None = None) -> dict[str, Any] | None:
    """Pick program bytes from caller arguments — typed-array only, no strings.

    Rejects arbitrary strings for hybrid capture. Only accepts typed arrays.
    """
    if not args:
        return None
    typed = []
    for a in args:
        if not isinstance(a, dict) or not a.get("base64") or not a.get("length"):
            continue
        if handler_b64 and a.get("base64") == handler_b64:
            continue
        if not is_valid_typed_program_bytes(a, handler_b64):
            continue
        typed.append(a)
    if typed:
        return typed[-1]
    return None


def extract_gab_from_caller(caller_event: dict[str, Any]) -> int | None:
    """Extract optional qab/cells metadata, never the native dispatch key."""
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
                return None

    if len(args) > 3 and isinstance(args[3], (int, float)) and not isinstance(args[3], bool):
        if 0 <= args[3] <= 255:
            return int(args[3])
    return None


def find_real_gbb_entry(trace: dict[str, Any]) -> dict[str, Any]:
    """Find the REAL recordGBB entry from the probe trace.

    The real GBB entry:
    1. Is a caller event whose name appears in the wH dispatch callers
    2. Has large typed-array program bytes (>100 bytes) in its arguments
    3. Comes with actual recordGBB state containing integer pab; qab is optional
    4. Has PC/key evidence and a subsequent matching dispatch observation
    """
    events = trace.get("events", [])
    callers = [e for e in events if e.get("t") == "caller"]
    calls = [e for e in events if e.get("t") == "call"]
    gbb_records = trace.get("gbb")
    best_gbb = gbb_records[0] if isinstance(gbb_records, list) and gbb_records else None
    pab_initial = best_gbb.get("pab") if isinstance(best_gbb, dict) else None
    if type(pab_initial) is not int or not 0 <= pab_initial <= 255:
        return {"valid": False, "reason": "no_valid_initial_gbb_pab"}
    qab = best_gbb.get("qab")
    if type(qab) is not int or not 0 <= qab <= 255:
        qab = None

    # Find the real dispatch table (most calls with variable opcodes and function elements)
    by_table = {}
    for c in calls:
        table = c.get("table", "")
        if table not in by_table:
            by_table[table] = []
        by_table[table].append(c)

    best_table = None
    best_score = 0
    for table, table_calls in by_table.items():
        opcodes = set(c.get("opcode") for c in table_calls)
        element_kinds = set(c.get("elementKind") for c in table_calls)
        has_fn = "functions" in element_kinds
        score = len(opcodes) * len(table_calls) if has_fn else 0
        if score > best_score:
            best_score = score
            best_table = table

    if not best_table:
        return {"valid": False, "reason": "no_dispatch_table"}

    def caller_names(call: dict[str, Any]) -> set[str]:
        path = call.get("callerPath")
        names = path if isinstance(path, list) else []
        return {name for name in [*names, call.get("caller")] if isinstance(name, str)}

    table_callers = set().union(*(caller_names(c) for c in by_table[best_table]))

    # A large trailing invocation is not evidence unless it has a valid pab and
    # a subsequent dispatch. Select the earliest complete pair in trace order.
    selected = None
    for event_index, candidate in enumerate(events):
        if candidate.get("t") != "caller" or candidate.get("name") not in table_callers:
            continue
        args = candidate.get("args", [])
        program = next((
            arg for arg in args
            if isinstance(arg, dict)
            and arg.get("type") in ("[object Uint8Array]", "Uint8Array")
            and type(arg.get("length")) is int
            and arg["length"] > 100
            and isinstance(arg.get("base64"), str)
            and arg["base64"]
        ), None)
        if program is None:
            continue
        gbb_name = candidate.get("name")
        dispatch = next((
            event for event in events[event_index + 1:]
            if event.get("t") == "call"
            and event.get("table") == best_table
            and gbb_name in caller_names(event)
        ), None)
        if dispatch is not None:
            selected = (candidate, program, dispatch)
            break

    if selected is None:
        return {"valid": False, "reason": "no_valid_gbb_dispatch_pair"}

    best_caller, program, dispatch = selected
    program_b64 = program["base64"]
    program_len = program["length"]
    pc_values = []
    key_values = []

    # Retain all observations for diagnostics; the opcode remains bound to the
    # selected invocation's nearest subsequent matching dispatch above.
    gbb_name = best_caller.get("name", "")
    gbb_site = best_caller.get("site", 0)
    for c in callers:
        if c.get("name") == gbb_name and c.get("site") == gbb_site:
            c_args = c.get("args", [])
            if len(c_args) > 2 and isinstance(c_args[2], (int, float)):
                pc_values.append(int(c_args[2]))
            if len(c_args) > 3 and isinstance(c_args[3], (int, float)):
                key_values.append(int(c_args[3]))
    opcode = dispatch.get("opcode")
    if type(opcode) is not int or not 0 <= opcode <= 255:
        opcode = None

    return {
        "valid": program_b64 is not None,
        "program_bytes_base64": program_b64,
        "program_length": program_len,
        "pab_initial": pab_initial,
        "numeric_key": qab,
        "gbb_caller_name": gbb_name,
        "gbb_site": gbb_site,
        "pc_transitions": pc_values,
        "key_transitions": key_values,
        "table_name": best_table,
        "opcode": opcode,
        "opcode_site": dispatch.get("site"),
        "source": "gbb",
    }


def find_dispatch_source_site(
    orchestrator_source: str,
    table_name: str,
    observed_site: Any = None,
) -> dict[str, Any]:
    """Resolve only the selected dispatch's source site for debugger fallback."""
    pattern = rf"\(\s*[^,]+,\s*{re.escape(table_name)}\[(\w+)\]\)\s*\("
    matches = list(re.finditer(pattern, orchestrator_source))
    if not matches:
        return {"valid": False, "reason": f"no_dispatch_for_{table_name}"}
    match = next((m for m in matches if m.start() == observed_site), None)
    if match is None:
        return {"valid": False, "reason": "selected_dispatch_site_not_found"}
    return {
        "valid": True,
        "offset": match.start(),
        "index_expr": match.group(1),
        "table_name": table_name,
    }


def find_wh_dispatch_opcode(orchestrator_source: str, table_name: str) -> dict[str, Any]:
    """Find the opcode from a wH dispatch site in the orchestrator source.

    wH dispatch uses literal constant indices: (prefix, wH[206])(machine).
    The opcode is directly readable from the source constant.

    Returns:
        A dict with 'opcode', 'offset', 'table_name', or {'valid': False}.
    """
    # Find dispatch patterns for the specific table
    pattern = rf"\(\s*[^,]+,\s*{re.escape(table_name)}\[(\w+)\]\)\s*\("
    matches = list(re.finditer(pattern, orchestrator_source))

    if not matches:
        return {"valid": False, "reason": f"no_dispatch_for_{table_name}"}

    # Use the first dispatch site's constant index as the opcode
    first = matches[0]
    index_str = first.group(1)
    if index_str.isdigit():
        return {
            "valid": True,
            "opcode": int(index_str),
            "offset": first.start(),
            "table_name": table_name,
            "source": "source_constant",
        }

    # Non-literal index — need to evaluate at runtime
    return {
        "valid": True,
        "opcode": None,  # Needs runtime evaluation
        "offset": first.start(),
        "table_name": table_name,
        "index_expr": index_str,
        "source": "runtime_evaluation",
    }


def capture_opcode_from_debugger(
    ws_url: str,
    orchestrator_source: str,
    table_name: str,
    target_url: str = TARGET_URL,
    *,
    dispatch_offset: int | None = None,
) -> dict[str, Any]:
    """Capture the dispatch opcode from CDP Debugger.

    For wH (literal constant indices), the opcode is read from the source.
    For non-literal indices, evaluates the index expression at the pause.
    """
    if dispatch_offset is not None:
        dispatch = find_dispatch_source_site(orchestrator_source, table_name, dispatch_offset)
        if dispatch.get("valid"):
            dispatch["opcode"] = None
            dispatch["source"] = "runtime_evaluation"
    else:
        dispatch = find_wh_dispatch_opcode(orchestrator_source, table_name)
    if not dispatch.get("valid"):
        return {"valid": False, "reason": dispatch.get("reason", "unknown")}

    # If the opcode is a source constant, return it directly
    if dispatch.get("source") == "source_constant":
        return {
            "valid": True,
            "opcode": dispatch["opcode"],
            "table_name": table_name,
            "source": "source_constant",
        }

    # Non-literal index — need CDP Debugger to evaluate
    dispatch_offset = dispatch["offset"]
    dispatch_index_expr = dispatch["index_expr"]

    ws = websocket.create_connection(ws_url, timeout=30)
    msg_id = 0
    events = []

    def send(method, params=None):
        nonlocal msg_id
        msg_id += 1
        ws.send(json.dumps({"id": msg_id, "method": method, "params": params or {}}))
        return msg_id

    def call(method, params=None, timeout=10):
        mid = send(method, params)
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                raw = ws.recv()
            except Exception:
                break
            msg = json.loads(raw)
            if msg.get("id") == mid:
                return msg.get("result", {})
            if "method" in msg:
                events.append(msg)
        return {"error": "timeout"}

    try:
        call("Debugger.enable")
        call("Runtime.enable")
        call("Page.enable")
        call("Network.enable")
        call("Network.clearBrowserCookies")

        call("Fetch.enable", {
            "patterns": [{
                "urlPattern": "*orchestrate/chl_page*",
                "resourceType": "Script",
                "requestStage": "Response",
            }],
        })

        r = call("Debugger.setBreakpointByUrl", {
            "urlRegex": "orchestrate/chl_page",
            "lineNumber": 0,
            "columnNumber": dispatch_offset,
        })
        bp_id = r.get("breakpointId", "")

        call("Page.navigate", {"url": target_url})

        ws.settimeout(0.5)
        deadline = time.time() + CAPTURE_TIMEOUT
        opcode = None

        while time.time() < deadline:
            try:
                raw = ws.recv()
            except Exception:
                continue
            msg = json.loads(raw)
            if msg.get("method") == "Fetch.requestPaused":
                params = msg.get("params", {})
                rid = params.get("requestId", "")
                send("Fetch.continueRequest", {"requestId": rid})
                continue

            if msg.get("method") != "Debugger.paused":
                continue

            params = msg.get("params", {})
            frames = params.get("callFrames", [])
            if not frames:
                send("Debugger.resume")
                continue

            top = frames[0]
            cf_id = top.get("callFrameId", "")

            eval_expr = f"""(function() {{
              try {{
                var idx = {dispatch_index_expr};
                return {{ index: idx, type: typeof idx }};
              }} catch(e) {{ return {{ error: String(e) }}; }}
            }})()"""

            r = call("Debugger.evaluateOnCallFrame", {
                "callFrameId": cf_id,
                "expression": eval_expr,
                "returnByValue": True,
            })
            index_result = r.get("result", {}).get("value", {})
            opcode = index_result.get("index")

            send("Debugger.resume")
            break

        if bp_id:
            call("Debugger.removeBreakpoint", {"breakpointId": bp_id})

        if opcode is None:
            return {"valid": False, "reason": "no_dispatch_pause"}

        return {
            "valid": True,
            "opcode": opcode if isinstance(opcode, (int, float)) else None,
            "table_name": table_name,
            "source": "debugger",
        }
    finally:
        try:
            call("Fetch.disable")
            call("Debugger.disable")
        except Exception:
            pass
        ws.close()


def corrected_hybrid_capture(
    trace: dict[str, Any],
    orchestrator_source: str,
    ws_url: str | None = None,
    target_url: str = TARGET_URL,
) -> CorrectedSnapshot:
    """Produce a corrected dispatch snapshot from hybrid GBB + CDP Debugger.

    1. Find the REAL GBB entry with typed-array program bytes and raw pab
    2. Use the observed opcode at the selected GBB's subsequent dispatch
    3. Validate presence of PC/key evidence
    4. Fail closed if any validation fails
    """
    snapshot = CorrectedSnapshot()

    # Step 1: Find the REAL GBB entry
    gbb = find_real_gbb_entry(trace)
    if not gbb.get("valid"):
        raise HybridV3Error("gbb_not_found", {"reason": gbb.get("reason", "unknown")})

    snapshot.program_bytes_base64 = gbb.get("program_bytes_base64")
    snapshot.program_length = gbb.get("program_length", 0)
    snapshot.pab_initial = gbb.get("pab_initial")
    snapshot.numeric_key = gbb.get("numeric_key")
    snapshot.gbb_caller_name = gbb.get("gbb_caller_name")
    snapshot.gbb_site = gbb.get("gbb_site")
    snapshot.pc_transitions = gbb.get("pc_transitions", [])
    snapshot.key_transitions = gbb.get("key_transitions", [])
    snapshot.table_name = gbb.get("table_name")
    snapshot.opcode = gbb.get("opcode")
    snapshot.source = "gbb"

    # Validate GBB fields
    if snapshot.program_length < 100:
        raise HybridV3Error("program_too_small", {
            "length": snapshot.program_length,
            "reason": "program_length < 100 looks like a decoy/helper",
        })

    if type(snapshot.pab_initial) is not int or not (0 <= snapshot.pab_initial <= 255):
        raise HybridV3Error("invalid_pab_initial", {"key": snapshot.pab_initial})

    if not snapshot.has_pc_transitions():
        raise HybridV3Error("no_pc_evidence", {
            "pc_count": len(snapshot.pc_transitions or []),
        })
    if not snapshot.has_key_transitions():
        raise HybridV3Error("no_key_evidence", {
            "key_count": len(snapshot.key_transitions or []),
        })

    # Only a missing observed non-literal opcode needs a live debugger.
    if snapshot.opcode is None:
        dispatch = find_dispatch_source_site(
            orchestrator_source, snapshot.table_name, gbb.get("opcode_site"),
        )
        if not dispatch.get("valid"):
            raise HybridV3Error("opcode_capture_failed", {"reason": dispatch.get("reason")})
        if dispatch["index_expr"].isdigit():
            raise HybridV3Error("opcode_capture_failed", {"reason": "observed_opcode_missing"})
        if not ws_url:
            raise HybridV3Error("cdp_required", {"reason": "non_literal_dispatch"})
        opcode_result = capture_opcode_from_debugger(
            ws_url, orchestrator_source, snapshot.table_name, target_url,
            dispatch_offset=dispatch["offset"],
        )
        if not opcode_result.get("valid"):
            raise HybridV3Error("opcode_capture_failed", {
                "reason": opcode_result.get("reason", "unknown"),
            })
        snapshot.opcode = opcode_result.get("opcode")
    snapshot.source = "hybrid"

    # Step 3: Final validation
    if not snapshot.is_complete():
        missing = []
        if not snapshot.program_bytes_base64:
            missing.append("program_bytes")
        if snapshot.pab_initial is None:
            missing.append("pab_initial")
        if snapshot.opcode is None:
            missing.append("opcode")
        raise HybridV3Error("incomplete_snapshot", {"missing": missing})

    return snapshot


def main() -> int:
    """CLI entry point for corrected hybrid capture."""
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trace", type=Path, help="probe trace JSON file")
    parser.add_argument("--orchestrator", type=Path, required=True, help="raw orchestrator script")
    parser.add_argument("--target", default=TARGET_URL)
    parser.add_argument("--output", "-o", type=Path, default=Path("out/corrected-snapshot.json"))
    args = parser.parse_args()

    trace = json.loads(args.trace.read_text(encoding="utf-8"))
    orchestrator_source = args.orchestrator.read_text(encoding="utf-8")

    try:
        try:
            snapshot = corrected_hybrid_capture(trace, orchestrator_source, target_url=args.target)
        except HybridV3Error as e:
            if e.code != "cdp_required":
                raise
            import http.client
            conn = http.client.HTTPConnection(CDP_HTTP, timeout=10)
            try:
                conn.request("GET", "/json/list")
                resp = conn.getresponse()
                targets = json.loads(resp.read().decode("utf-8", "replace"))
            finally:
                conn.close()
            page = next((t for t in targets if t.get("type") == "page"), None)
            if not page:
                raise HybridV3Error("cdp_required", {"reason": "no_page_target"})
            snapshot = corrected_hybrid_capture(
                trace, orchestrator_source, page["webSocketDebuggerUrl"], args.target,
            )
    except HybridV3Error as e:
        result = {"error": e.code, "detail": e.detail}
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(json.dumps({"complete": False, "error": e.code, "detail": e.detail}))
        return 1

    args.output.parent.mkdir(parents=True, exist_ok=True)
    snapshot_dict = {
        "program_bytes_base64": snapshot.program_bytes_base64,
        "program_length": snapshot.program_length,
        "pab_initial": snapshot.pab_initial,
        "numeric_key": snapshot.numeric_key,
        "opcode": snapshot.opcode,
        "table_name": snapshot.table_name,
        "gbb_caller_name": snapshot.gbb_caller_name,
        "gbb_site": snapshot.gbb_site,
        "pc_transitions": snapshot.pc_transitions,
        "key_transitions": snapshot.key_transitions,
        "source": snapshot.source,
        "complete": snapshot.is_complete(),
    }
    args.output.write_text(json.dumps(snapshot_dict, indent=2), encoding="utf-8")

    summary = snapshot.summary()
    summary["output_file"] = args.output.name
    print(json.dumps(summary, indent=2))
    return 0 if summary["complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
