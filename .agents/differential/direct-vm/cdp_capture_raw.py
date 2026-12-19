#!/usr/bin/env python3
"""cdp_capture_raw.py — save the RAW orchestrator script runner-local.

Maintenance-only. Drives an already-running real Chromium via CDP. Intercepts
the challenge-platform orchestrator script request (Fetch.requestPaused),
reads the genuine response body with Fetch.getResponseBody, writes it to a
runner-local file, then continues the request UNMODIFIED so the real page
executes the genuine script (no instrumentation injected on this pass).

This produces the raw orchestrator that decode_strings.cjs decodes and
state-instrument.cjs instruments, so the workflow never depends on a
pre-existing untracked raw artifact. Authorized target only.

The raw script is secret-bearing challenge material: it stays runner-local and
is deleted by the workflow's cleanup step. Never committed or uploaded.
"""
from __future__ import annotations

import argparse
import base64
import json
import sys
import time
from pathlib import Path

try:  # websocket-client is present on the runner; tests inject a fake transport.
    import websocket  # type: ignore
except ModuleNotFoundError:  # pragma: no cover - exercised only without the dep
    websocket = None  # type: ignore[assignment]

CDP_HTTP = "127.0.0.1:9222"
TARGET_URL = "https://challenge.buytea.xyz/resources/js-protected"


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
        if msg.get("method") == "Fetch.requestPaused":
            self._on_request_paused(msg["params"])

    def _on_request_paused(self, p):
        raise NotImplementedError

    def pump(self, seconds: float, stop_when=None):
        deadline = time.time() + seconds
        self.ws.settimeout(0.5)
        while time.time() < deadline:
            if stop_when and stop_when():
                break
            try:
                msg = json.loads(self.ws.recv())
            except websocket.WebSocketTimeoutException:
                continue
            except Exception:
                break
            if "method" in msg:
                self._handle_event(msg)
        self.ws.settimeout(60)


def capture_raw(output: Path, target: str, wait_seconds: float) -> dict:
    """Intercept the orchestrator, save its raw body, continue unmodified.

    Returns a bounded summary (no script text). The raw bytes go only to
    ``output``.
    """
    page = next((t for t in http_json("/json/list") if t.get("type") == "page"), None)
    if not page:
        raise SystemExit("no page target on existing CDP endpoint")

    captured = {"count": 0, "bytes": 0, "done": False}

    class Driver(CDP):
        def _on_request_paused(self, p):
            url = p.get("request", {}).get("url", "")
            rid = p.get("requestId")
            is_orchestrator = "orchestrate/chl_page" in url
            if is_orchestrator and p.get("resourceType") == "Script" and not captured["done"]:
                # Response-stage pause: read the genuine body, then continue.
                try:
                    body = self.call("Fetch.getResponseBody", {"requestId": rid})
                    raw_b64 = body.get("body", "")
                    data = base64.b64decode(raw_b64) if body.get("base64Encoded") else raw_b64.encode("utf-8")
                    output.parent.mkdir(parents=True, exist_ok=True)
                    output.write_bytes(data)
                    captured["count"] += 1
                    captured["bytes"] = len(data)
                    captured["done"] = True
                except Exception as e:  # noqa: BLE001 - report and continue unmodified
                    print(f"getResponseBody error: {e}", file=sys.stderr)
                self.send("Fetch.continueRequest", {"requestId": rid})
            else:
                self.send("Fetch.continueRequest", {"requestId": rid})

    cdp = Driver(page["webSocketDebuggerUrl"])
    try:
        cdp.call("Page.enable")
        cdp.call("Runtime.enable")
        # Intercept at the RESPONSE stage so the genuine body is available.
        cdp.call("Fetch.enable", {
            "patterns": [{
                "urlPattern": "*orchestrate/chl_page*",
                "resourceType": "Script",
                "requestStage": "Response",
            }],
        })
        cdp.call("Page.navigate", {"url": target})
        cdp.pump(wait_seconds, stop_when=lambda: captured["done"])
    finally:
        cdp.ws.close()

    return {
        "target": target,
        "intercepted_orchestrator": captured["count"],
        "raw_bytes": captured["bytes"],
        "output": str(output),
        "captured": captured["done"],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", "-o", type=Path, required=True, help="runner-local raw orchestrator.js to write")
    parser.add_argument("--target", default=TARGET_URL, help="authorized target URL")
    parser.add_argument("--wait-seconds", type=float, default=25.0, help="max capture wait")
    args = parser.parse_args()

    summary = capture_raw(args.output, args.target, args.wait_seconds)
    # Bounded summary only; never echo script text.
    print(json.dumps(summary))
    return 0 if summary["captured"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
