"""Offline contracts for the raw-orchestrator CDP capture script.

No browser, no network. The CDP transport is faked so the response-stage
interception logic (base64 body decode -> runner-local file -> continue
unmodified) is exercised deterministically.
"""
from __future__ import annotations

import base64
import importlib.util
import json
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SCRIPT = REPO_ROOT / ".agents" / "differential" / "direct-vm" / "cdp_capture_raw.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("cdp_capture_raw", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def capture():
    return _load_module()


def test_script_exists_and_loads(capture) -> None:
    assert SCRIPT.is_file()
    assert hasattr(capture, "capture_raw")
    assert hasattr(capture, "CDP")
    assert capture.TARGET_URL.startswith("https://")


def test_no_page_target_exits(capture, monkeypatch) -> None:
    monkeypatch.setattr(capture, "http_json", lambda path: [])
    with pytest.raises(SystemExit):
        capture.capture_raw(Path("unused.js"), capture.TARGET_URL, 0.1)


class _FakeTimeout(Exception):
    """Stands in for websocket.WebSocketTimeoutException in the fake transport."""


class _FakeWS:
    """Minimal fake websocket: records sent frames, returns queued replies."""

    def __init__(self, replies):
        self.sent = []
        self._replies = list(replies)
        self.timeout = None

    def send(self, text):
        self.sent.append(json.loads(text))

    def recv(self):
        if not self._replies:
            raise _FakeTimeout()
        return json.dumps(self._replies.pop(0))

    def settimeout(self, value):
        self.timeout = value

    def close(self):
        pass


def _install_fake_websocket(capture, monkeypatch, fake):
    """Inject a fake websocket module whose timeout matches the transport's."""
    import types

    fake_module = types.SimpleNamespace(
        create_connection=lambda url, timeout: fake,
        WebSocketTimeoutException=_FakeTimeout,
    )
    monkeypatch.setattr(capture, "websocket", fake_module)


def test_response_stage_capture_decodes_base64_and_continues(capture, monkeypatch, tmp_path) -> None:
    raw_script = b"window._cf_chl_opt={};/* synthetic raw orchestrator */"
    body_b64 = base64.b64encode(raw_script).decode("ascii")

    monkeypatch.setattr(capture, "http_json", lambda path: [
        {"type": "page", "webSocketDebuggerUrl": "ws://fake"}
    ])

    # Sequence of CDP replies the driver will consume.
    replies = [
        {"id": 1, "result": {}},  # Page.enable
        {"id": 2, "result": {}},  # Runtime.enable
        {"id": 3, "result": {}},  # Fetch.enable
        {"id": 4, "result": {}},  # Page.navigate
        # requestPaused event (response stage) arrives during pump:
        {"method": "Fetch.requestPaused", "params": {
            "requestId": "rid-1",
            "resourceType": "Script",
            "request": {"url": "https://x/orchestrate/chl_page"},
        }},
        # getResponseBody reply:
        {"id": 5, "result": {"body": body_b64, "base64Encoded": True}},
    ]

    fake = _FakeWS(replies)
    _install_fake_websocket(capture, monkeypatch, fake)

    out = tmp_path / "orchestrator.raw.js"
    summary = capture.capture_raw(out, capture.TARGET_URL, 2.0)

    assert summary["captured"] is True
    assert summary["raw_bytes"] == len(raw_script)
    assert out.read_bytes() == raw_script
    # The request must be continued unmodified (no fulfillRequest).
    methods = [f.get("method") for f in fake.sent]
    assert "Fetch.continueRequest" in methods
    assert "Fetch.fulfillRequest" not in methods
    # Fetch.enable must request the Response stage.
    fetch_enable = next(f for f in fake.sent if f.get("method") == "Fetch.enable")
    assert fetch_enable["params"]["patterns"][0]["requestStage"] == "Response"


def test_summary_contains_no_script_text(capture, monkeypatch, tmp_path) -> None:
    raw_script = b"secret-challenge-body"
    body_b64 = base64.b64encode(raw_script).decode("ascii")
    monkeypatch.setattr(capture, "http_json", lambda path: [
        {"type": "page", "webSocketDebuggerUrl": "ws://fake"}
    ])
    replies = [
        {"id": 1, "result": {}},
        {"id": 2, "result": {}},
        {"id": 3, "result": {}},
        {"id": 4, "result": {}},
        {"method": "Fetch.requestPaused", "params": {
            "requestId": "rid-1", "resourceType": "Script",
            "request": {"url": "https://x/orchestrate/chl_page"},
        }},
        {"id": 5, "result": {"body": body_b64, "base64Encoded": True}},
    ]
    fake = _FakeWS(replies)
    _install_fake_websocket(capture, monkeypatch, fake)
    out = tmp_path / "orchestrator.raw.js"
    summary = capture.capture_raw(out, capture.TARGET_URL, 2.0)
    assert "secret-challenge-body" not in json.dumps(summary)


def test_cdp_state_never_forwards_console_values() -> None:
    source = (REPO_ROOT / ".agents" / "differential" / "direct-vm" / "cdp_state.py").read_text(
        encoding="utf-8"
    )
    # Secret page values/descriptions must not be forwarded into CI logs.
    assert "Runtime.consoleAPICalled" not in source
    assert "console_logs" not in source
    assert 'arg.get("description"' not in source


def test_cdp_state_attaches_initial_gbb_provenance_to_probe_trace() -> None:
    import importlib.util

    path = REPO_ROOT / ".agents" / "differential" / "direct-vm" / "cdp_state.py"
    spec = importlib.util.spec_from_file_location("cdp_state_for_seed_tests", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    attach = getattr(module, "_attach_initial_gbb", None)
    assert attach is not None
    trace = attach(
        {"events": [{"t": "caller", "args": ["object", "program", 90, 38791]}]},
        {"gbb": [{"pab": 0, "qab": 218}]},
    )
    assert trace["gbb"] == [{"pab": 0, "qab": 218}]
    assert trace["events"][0]["args"][2] == 90
