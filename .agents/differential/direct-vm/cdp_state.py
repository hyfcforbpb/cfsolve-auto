#!/usr/bin/env python3
"""cdp_state.py — capture first-opcode43 decode inputs for native replay.

Reuses the cdp_intercept.py approach (real Edge via CDP, Fetch interception of
the orchestrator script) but serves the STATE-instrumented decoded script and
drains window.__vmState: first pV/gbb args, first pi/pR argument snapshots
(key register, program bytes base64, table length), and the first table-call
opcode + key register.

Authorized target only: https://challenge.buytea.xyz/resources/js-protected
All state (program bytes base64, keys) stays local under out/. Never committed.
"""
from __future__ import annotations

import base64
import json
import sys
import time
from pathlib import Path

import websocket  # websocket-client

CDP_HTTP = "127.0.0.1:9222"
TARGET_URL = "https://challenge.buytea.xyz/resources/js-protected"
HERE = Path(__file__).parent
OUT_DIR = HERE / "out"
# The state script is produced by the AST/structural instrumenter (works on
# renamed runner variants). Build it first:
#   node ast-instrument.cjs ../mirror/record/buytea/script.js -o out/script.aststate.js
# For a LIVE variant, capture the served orchestrator script and run the AST
# instrumenter on it instead (it discovers renamed identifiers structurally).
INSTRUMENTED = HERE / "out" / "script.aststate.js"
BROWSER_BUNDLE = HERE / "out" / "browser-bundle.js"


def http_json(path: str):
    import http.client

    conn = http.client.HTTPConnection(CDP_HTTP, timeout=10)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        return json.loads(resp.read().decode("utf-8", "replace"))
    finally:
        conn.close()


class CDP:
    def __init__(self, ws_url: str):
        self.ws = websocket.create_connection(ws_url, timeout=60)
        self._id = 0
        self.events = []

    def _next(self):
        self._id += 1
        return self._id

    def send(self, method: str, params=None):
        mid = self._next()
        self.ws.send(json.dumps({"id": mid, "method": method, "params": params or {}}))
        return mid

    def call(self, method: str, params=None, timeout=60):
        mid = self.send(method, params)
        deadline = time.time() + timeout
        while time.time() < deadline:
            msg = json.loads(self.ws.recv())
            if msg.get("id") == mid:
                if "error" in msg:
                    raise RuntimeError(f"{method}: {msg['error']}")
                return msg.get("result", {})
            if "method" in msg:
                self._handle_event(msg)
        raise TimeoutError(f"no result for {method}")

    def _handle_event(self, msg):
        self.events.append(msg)
        if msg.get("method") == "Fetch.requestPaused":
            self._on_request_paused(msg["params"])

    def _on_request_paused(self, p):
        raise NotImplementedError

    def pump(self, seconds: float):
        deadline = time.time() + seconds
        self.ws.settimeout(0.5)
        while time.time() < deadline:
            try:
                msg = json.loads(self.ws.recv())
            except websocket.WebSocketTimeoutException:
                continue
            except Exception:
                break
            if "method" in msg:
                self._handle_event(msg)
        self.ws.settimeout(60)


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    instrumented = INSTRUMENTED.read_text(encoding="utf-8")
    instrumented_b64 = base64.b64encode(instrumented.encode("utf-8")).decode("ascii")

    # The recorder is the portion of the instrumented file before the first
    # original script byte. state-instrument.cjs prepends RECORDER to the raw
    # script; the raw script begins with "window._cf_chl_opt". Split there.
    marker = "window._cf_chl_opt"
    idx = instrumented.find(marker)
    recorder_src = instrumented[:idx] if idx > 0 else ""

    targets = http_json("/json/list")
    page = next((t for t in targets if t.get("type") == "page"), None)
    if not page:
        print("no page target", file=sys.stderr)
        sys.exit(2)

    intercepted = {"count": 0, "urls": []}

    class Driver(CDP):
        def _on_request_paused(self, p):
            url = p.get("request", {}).get("url", "")
            rid = p.get("requestId")
            is_orchestrator = "orchestrate/chl_page" in url
            if is_orchestrator and p.get("resourceType") == "Script":
                intercepted["count"] += 1
                intercepted["urls"].append(url)
                try:
                    self.send("Fetch.fulfillRequest", {
                        "requestId": rid,
                        "responseCode": 200,
                        "responseHeaders": [
                            {"name": "Content-Type", "value": "application/javascript; charset=utf-8"},
                            {"name": "Cache-Control", "value": "no-store"},
                        ],
                        "body": instrumented_b64,
                    })
                except Exception as e:
                    print("fulfill error:", e, file=sys.stderr)
                    self.send("Fetch.continueRequest", {"requestId": rid})
            else:
                self.send("Fetch.continueRequest", {"requestId": rid})

    cdp = Driver(page["webSocketDebuggerUrl"])
    cdp.call("Page.enable")
    cdp.call("Runtime.enable")

    # Enable console log capture
    console_logs = []
    original_handle_event = cdp._handle_event
    def handle_event_with_console(msg):
        if msg.get("method") == "Runtime.consoleAPICalled":
            params = msg.get("params", {})
            args = params.get("args", [])
            log_msg = " ".join(str(arg.get("value", arg.get("description", ""))) for arg in args)
            console_logs.append(f"[{params.get('type')}] {log_msg}")
            print(f"CONSOLE: [{params.get('type')}] {log_msg}", file=sys.stderr)
        original_handle_event(msg)
    cdp._handle_event = handle_event_with_console

    # Inject the browser bundle for dynamic code instrumentation (Function, Blob, eval)
    if BROWSER_BUNDLE.exists():
        browser_bundle_src = BROWSER_BUNDLE.read_text(encoding="utf-8")
        cdp.call("Page.addScriptToEvaluateOnNewDocument", {"source": browser_bundle_src})
        print("Injected browser bundle for dynamic code instrumentation", file=sys.stderr)

    if recorder_src:
        cdp.call("Page.addScriptToEvaluateOnNewDocument", {"source": recorder_src})
    cdp.call("Fetch.enable", {
        "patterns": [{"urlPattern": "*orchestrate/chl_page*", "resourceType": "Script"}],
    })
    cdp.call("Page.navigate", {"url": TARGET_URL})
    cdp.pump(25.0)

    # Check probe immediately after pump
    probe_check = cdp.call("Runtime.evaluate", {
        "expression": "window.__vmProbe ? window.__vmProbe.events.length : 0",
        "returnByValue": True,
    })
    print(f"Probe events after pump: {probe_check.get('result', {}).get('value')}", file=sys.stderr)

    # STATIC MODE: drain window.__vmState first.
    drain = cdp.call("Runtime.evaluate", {
        "expression": "JSON.stringify(window.__vmState || null)",
        "returnByValue": True,
    })
    state_value = drain.get("result", {}).get("value")
    state = json.loads(state_value) if state_value else None

    # Check if the static state is complete (has all required snapshot fields).
    # Incomplete static states must fall back to probe, not just null states.
    # Use type(x) is int to reject Python bool (which is a subclass of int).
    def _state_complete(s):
        if not s:
            return False
        pi_entry = s.get("piEntry") or {}
        table_bytes = pi_entry.get("tableBytes") or {}
        base64 = table_bytes.get("base64")
        table_len = pi_entry.get("tableLen")
        pi_dispatch = s.get("piDispatch") or {}
        opcode = pi_dispatch.get("opcode")
        gbb = s.get("gbb") or []
        qab = gbb[0].get("qab") if gbb else None
        return (
            isinstance(base64, str) and len(base64) > 0
            and type(table_len) is int and table_len > 0
            and type(opcode) is int
            and type(qab) is int
        )

    # RUNTIME FALLBACK: when static mode yields no state OR an incomplete state,
    # drain window.__vmProbe, save the probe trace runner-local, and invoke
    # runtime-identify.cjs to produce the SAME state shape as static mode.
    # Subprocess stdout/stderr is sanitized so raw state never prints.
    if not _state_complete(state):
        # Set state=None BEFORE attempting recovery, so null/empty probe does not
        # retain incomplete static state.
        state = None
        # Use a custom serializer to avoid circular references
        probe_drain = cdp.call("Runtime.evaluate", {
            "expression": """
            (function() {
              if (!window.__vmProbe || !window.__vmProbe.events) return JSON.stringify({events: []});
              var seen = [];
              return JSON.stringify({events: window.__vmProbe.events}, function(key, value) {
                if (typeof value === 'object' && value !== null) {
                  if (seen.indexOf(value) >= 0) return '[Circular]';
                  seen.push(value);
                }
                return value;
              });
            })()
            """,
            "returnByValue": True,
        })
        print(f"Probe drain result type: {probe_drain.get('result', {}).get('type')}", file=sys.stderr)
        probe_value = probe_drain.get("result", {}).get("value")
        print(f"Probe value type: {type(probe_value)}, length: {len(probe_value) if probe_value else 0}", file=sys.stderr)
        probe_trace = json.loads(probe_value) if probe_value else None
        print(f"Probe trace: {probe_trace is not None}, events: {len(probe_trace.get('events', [])) if probe_trace else 0}", file=sys.stderr)
        if probe_trace and probe_trace.get("events"):
            import subprocess

            trace_path = OUT_DIR / "probe-trace.json"
            trace_path.write_text(json.dumps(probe_trace), encoding="utf-8")
            state_path = OUT_DIR / "probe-state.json"
            # Invoke runtime-identify.cjs; its stdout is a sanitized summary only.
            proc = subprocess.run(
                ["node", str(HERE / "runtime-identify.cjs"), str(trace_path), "-o", str(state_path)],
                capture_output=True,
                text=True,
                timeout=60,
            )
            # Sanitize subprocess output: do NOT forward raw state to our stdout.
            if proc.returncode == 0 and state_path.exists():
                identified = json.loads(state_path.read_text(encoding="utf-8"))
                recovered_state = identified.get("state")
                # Revalidate the recovered state with _state_complete before projection.
                # If recovery is empty/fails/incomplete, set state=None instead of
                # retaining incomplete static state.
                if _state_complete(recovered_state):
                    state = recovered_state
                else:
                    state = None
            else:
                # runtime-identify failed (oracle_not_reached or error); state stays None.
                state = None
        else:
            # Empty or null probe trace: state stays None (incomplete static cleared).
            state = None

    out = {
        "target": TARGET_URL,
        "intercepted_orchestrator": intercepted["count"],
        "intercepted_urls": intercepted["urls"],
        "state": state,
    }
    (OUT_DIR / "chrome-state.json").write_text(json.dumps(out, indent=2), encoding="utf-8")

    # Stdout is SANITIZED: counts, booleans, and a content hash only. The raw
    # state (pV/gbb args, key registers, program base64, dispatch snapshots)
    # stays in the local chrome-state.json file and is NEVER printed to stdout.
    # This keeps the console output free of secret-bearing VM state while still
    # letting the workflow verify capture success and align on a hash.
    import hashlib

    state_bytes = json.dumps(state, sort_keys=True).encode("utf-8") if state else b""
    state_sha256 = hashlib.sha256(state_bytes).hexdigest() if state else None

    def _count_events(obj):
        # Count total numeric opcode/dispatch events without exposing them.
        if not isinstance(obj, dict):
            return 0
        n = 0
        for key in ("gbb",):
            v = obj.get(key)
            if isinstance(v, list):
                n += len(v)
        return n

    # Bounded diagnostics for probe recovery (raw events stay private).
    probe_present = probe_trace is not None
    probe_event_count = len(probe_trace.get("events", [])) if probe_trace else 0
    probe_call_count = len([e for e in (probe_trace.get("events", []) if probe_trace else []) if e.get("t") == "call"])
    probe_entry_count = len([e for e in (probe_trace.get("events", []) if probe_trace else []) if e.get("t") == "entry"])
    probe_caller_count = len([e for e in (probe_trace.get("events", []) if probe_trace else []) if e.get("t") == "caller"])
    probe_recovered_complete = _state_complete(state) if state else False
    probe_error = None
    if not probe_present:
        probe_error = "empty_probe"
    elif probe_event_count == 0:
        probe_error = "empty_probe"
    elif not probe_recovered_complete:
        # Try to identify the error category from the recovery process
        if probe_call_count == 0:
            probe_error = "no_dispatch"
        else:
            probe_error = "identify_failed"

    summary = {
        "intercepted": intercepted["count"],
        "captured": state is not None,
        "reached_pi_entry": bool(state and state.get("piEntry")),
        "reached_pR_entry": bool(state and state.get("pREntry")),
        "reached_pi_dispatch": bool(state and state.get("piDispatch")),
        "reached_pR_dispatch": bool(state and state.get("pRDispatch")),
        "gbb_call_count": _count_events(state) if state else 0,
        "state_sha256": state_sha256,
        "raw_file": "out/chrome-state.json",
        # Bounded probe diagnostics (raw events stay private)
        "probe_present": probe_present,
        "probe_event_count": probe_event_count,
        "probe_call_count": probe_call_count,
        "probe_entry_count": probe_entry_count,
        "probe_caller_count": probe_caller_count,
        "probe_recovered_complete": probe_recovered_complete,
        "probe_error": probe_error,
    }
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
