"""Offline safety contracts for the normal-Chrome candidate entrypoint."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from tools.profile_lab import normal_chrome
from tools.profile_lab.native_capture import NativeCapabilityStatus


TURNSTILE = "https://challenge.buytea.xyz/resources/turnstile"
CHALLENGE = "https://challenge.buytea.xyz/resources/js-protected"
GROUPS = "_d519ada7d0702fb9350985af"


def answers(*, true: bool = False, missing: bool = False) -> dict[str, object]:
    groups: dict[str, list[str]] = {
        "T": ["n.webdriver"] if true else [],
        "F": [] if true or missing else ["n.webdriver"],
    }
    return {
        "reference": "current",
        "probes": {"2": {"duration": 1, "fields": {GROUPS: groups}}},
        "navigator": {},
    }


def clean_frame(value: object = False) -> dict[str, object]:
    properties: dict[str, object] = {
        "document": "object",
        "d.cookie": {"string": ""},
    }
    if value is not None:
        properties["n.webdriver"] = {"boolean": value}
    return {"properties": properties}


def generated(profile: dict[str, object], donor: dict[str, object]) -> object:
    return SimpleNamespace(
        status=NativeCapabilityStatus.AVAILABLE,
        profile=profile,
        answers=donor,
    )


def base_profile() -> dict[str, object]:
    return {
        "engine": "chromium",
        "transport": {"headers": {"user-agent": "normal Chrome"}},
        "answers": "old.json",
    }


def test_cli_is_fail_closed_before_any_execution(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    async def unexpected(*args: object, **kwargs: object) -> None:
        raise AssertionError("browser/network execution was reached without --execute")

    monkeypatch.setattr(normal_chrome, "run_candidate", unexpected)
    with pytest.raises(SystemExit) as error:
        normal_chrome.main(["--output", str(tmp_path / "candidate")])
    assert error.value.code == 2
    assert not tmp_path.joinpath("candidate").exists()


def test_protocol_cli_defaults_to_both_and_rejects_unknown_values() -> None:
    args = normal_chrome.build_parser().parse_args(["--execute"])
    assert args.protocol == "both"
    with pytest.raises(SystemExit) as error:
        normal_chrome.build_parser().parse_args(["--execute", "--protocol", "invalid"])
    assert error.value.code == 2


@pytest.mark.parametrize("protocol", ["turnstile", "challenge_page"])
def test_single_protocol_cli_forwards_selection_and_reports_no_fake_pass(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
    protocol: str,
) -> None:
    selected: list[str] = []

    async def succeed(*args: object, **kwargs: object) -> dict[str, object]:
        selected.append(kwargs["protocol"])
        return {}

    monkeypatch.setattr(normal_chrome, "run_candidate", succeed)
    result = normal_chrome.main([
        "--execute",
        "--protocol",
        protocol,
        "--output",
        str(tmp_path / "candidate"),
    ])
    output = json.loads(capsys.readouterr().out)
    assert result == 0
    assert selected == [protocol]
    assert output[protocol] == "PASS"
    other = "challenge_page" if protocol == "turnstile" else "turnstile"
    assert other not in output


def test_normal_chrome_arguments_do_not_enable_automation_or_headless() -> None:
    arguments = normal_chrome.chrome_arguments(
        "chrome.exe",
        user_data_dir=Path("isolated-profile"),
        target=TURNSTILE,
        proxy_address="127.0.0.1:8080",
    )
    assert arguments[0] == "chrome.exe"
    assert arguments[-1] == TURNSTILE
    assert "--proxy-server=http://127.0.0.1:8080" in arguments
    assert "--remote-debugging-port" not in " ".join(arguments)
    assert "--no-sandbox" in arguments
    for forbidden in ("--enable-automation", "--headless"):
        assert forbidden not in arguments
    source = Path(normal_chrome.__file__).read_text(encoding="utf-8")
    assert "not a production browser parameter" in source


def test_capture_chrome_logging_is_opt_in_and_clean_frame_does_not_enable_it() -> None:
    log_path = Path("raw-capture") / "chrome.log"
    arguments = normal_chrome.chrome_arguments(
        "chrome.exe",
        user_data_dir=Path("isolated-profile"),
        target=TURNSTILE,
        proxy_address="127.0.0.1:8080",
        log_path=log_path,
    )
    assert "--enable-logging=stderr" in arguments
    assert not any(argument.startswith("--log-file=") for argument in arguments)
    clean_arguments = normal_chrome.chrome_arguments(
        "chrome.exe",
        user_data_dir=Path("clean-profile"),
        target="about:blank",
    )
    assert "--enable-logging=stderr" not in clean_arguments
    assert not any(argument.startswith("--log-file=") for argument in clean_arguments)
    source = Path(normal_chrome.__file__).read_text(encoding="utf-8")
    assert '_spawn_with_log(arguments, capture_dir / "chrome.log")' in source
    for forbidden in ("--enable-automation", "--headless", "--remote-debugging-port"):
        assert forbidden not in arguments


def test_spawn_with_log_directs_child_stderr_to_raw_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    observed: dict[str, object] = {}

    class Process:
        pass

    def popen(arguments: list[str], **kwargs: object) -> Process:
        stderr = kwargs["stderr"]
        observed["arguments"] = arguments
        observed["stderr"] = stderr
        observed["stderr_name"] = getattr(stderr, "name", None)
        observed["stdout"] = kwargs["stdout"]
        observed["stdin"] = kwargs["stdin"]
        observed["shell"] = kwargs["shell"]
        return Process()

    monkeypatch.setattr(normal_chrome.subprocess, "Popen", popen)
    log_path = tmp_path / "chrome.log"
    normal_chrome._spawn_with_log(["chrome.exe", "--enable-logging=stderr"], log_path)
    assert observed["arguments"] == ["chrome.exe", "--enable-logging=stderr"]
    assert observed["stderr_name"] == str(log_path)
    assert observed["stderr"].closed is True
    assert observed["stdout"] is normal_chrome.subprocess.DEVNULL
    assert observed["stdin"] is normal_chrome.subprocess.DEVNULL
    assert observed["shell"] is False


def test_complete_probe_session_requires_completion_and_probe_records(tmp_path: Path) -> None:
    session = tmp_path / "sessions" / "session-0000"
    session.mkdir(parents=True)
    (session / "session.json").write_text(json.dumps({"complete": False}), encoding="utf-8")
    (session / "capture.json").write_text(json.dumps({"payloads": []}), encoding="utf-8")
    assert not normal_chrome.has_complete_probe_session(tmp_path)
    (session / "session.json").write_text(json.dumps({"complete": True}), encoding="utf-8")
    (session / "capture.json").write_text(json.dumps({"payloads": [{"payload": {"1": {}}}]}), encoding="utf-8")
    assert normal_chrome.has_complete_probe_session(tmp_path)


@pytest.mark.parametrize("post_count", [0, 1, 2])
def test_incomplete_probe_session_reports_only_safe_count_summary(
    tmp_path: Path, post_count: int
) -> None:
    canaries = (
        "https://user:pass@example.test/private?token=secret",
        "raw-body-canary",
        "raw-error-canary",
        "cookie-secret-canary",
        "dynamic-payload-key-canary",
    )
    session = tmp_path / "sessions" / "session-0000"
    session.mkdir(parents=True)
    posts = [{
        "url": canaries[0],
        "body": canaries[1],
        "error": canaries[2],
        "Cookie": canaries[3],
    } for _ in range(post_count)]
    payloads = [{
        "url": canaries[0],
        "payload": {canaries[4]: canaries[1]},
    } for _ in range(post_count)]
    if post_count == 2:
        payloads[-1] = {"payload": {"1": {"secret": canaries[1]}}}
    (session / "session.json").write_text(json.dumps({
        "complete": False,
        "posts": posts,
        "error": canaries[2],
    }), encoding="utf-8")
    (session / "capture.json").write_text(json.dumps({
        "posts": posts,
        "payloads": payloads,
    }), encoding="utf-8")
    empty = tmp_path / "sessions" / "session-0001"
    empty.mkdir()
    (empty / "session.json").write_text(json.dumps({"complete": False, "posts": []}), encoding="utf-8")
    (empty / "capture.json").write_text(json.dumps({"posts": [], "payloads": []}), encoding="utf-8")

    summary = normal_chrome.probe_session_summary(tmp_path)
    assert summary == {
        "sessions": 2,
        "max_posts": post_count,
        "max_payloads": post_count,
        "has_probe_payload": post_count == 2,
    }
    with pytest.raises(normal_chrome.NormalChromeError) as error:
        normal_chrome.require_complete_probe_session(tmp_path)
    message = str(error.value)
    for expected in (
        "sessions=2",
        f"max_posts={post_count}",
        f"max_payloads={post_count}",
        f"has_probe_payload={str(post_count == 2).lower()}",
    ):
        assert expected in message
    for canary in canaries:
        assert canary not in json.dumps(summary)
        assert canary not in message
    assert "complete probe session" in message


def test_incomplete_error_console_log_categories_are_sanitized(tmp_path: Path) -> None:
    canaries = (
        "https://user:pass@example.test/private?token=secret",
        "raw-body-canary",
        "cookie-secret-canary",
        "dynamic-console-key-canary",
    )
    (tmp_path / "chrome.log").write_text("\n".join([
        f"Uncaught ReferenceError: {canaries[0]}",
        f"TypeError: {canaries[1]}",
        f"SyntaxError: {canaries[3]}",
        f"[123:ERROR:CONSOLE(0)] {canaries[2]}",
        f"net::ERR_FAILED {canaries[0]}",
        f"ERR_CERT_AUTHORITY_INVALID {canaries[2]}",
    ]), encoding="utf-8")

    summary = normal_chrome.chrome_log_summary(tmp_path / "chrome.log")
    assert summary == {
        "uncaught": 1,
        "reference_error": 1,
        "type_error": 1,
        "syntax_error": 1,
        "console_error": 1,
        "network_error": 1,
        "ssl_error": 1,
    }
    with pytest.raises(normal_chrome.NormalChromeError) as error:
        normal_chrome.require_complete_probe_session(tmp_path)
    message = str(error.value)
    assert (
        "console_log=uncaught:1,reference_error:1,type_error:1,"
        "syntax_error:1,console_error:1,network_error:1,ssl_error:1"
    ) in message
    for canary in canaries:
        assert canary not in json.dumps(summary)
        assert canary not in message


def test_network_error_codes_are_allowlisted_and_sanitized(tmp_path: Path) -> None:
    canary = "https://user:pass@example.test/private?token=secret"
    (tmp_path / "chrome.log").write_text(
        "\n".join([
            f"net::ERR_CONNECTION_RESET {canary}",
            f"net::ERR_CERT_AUTHORITY_INVALID {canary}",
            f"net::ERR_UNKNOWN_SECRET_CODE {canary}",
        ]),
        encoding="utf-8",
    )
    summary = normal_chrome.network_error_codes(tmp_path / "chrome.log")
    assert summary == {"ERR_CONNECTION_RESET": 1, "ERR_CERT_AUTHORITY_INVALID": 1}
    with pytest.raises(normal_chrome.NormalChromeError) as error:
        normal_chrome.require_complete_probe_session(tmp_path)
    message = str(error.value)
    assert "network_codes=ERR_CONNECTION_RESET:1,ERR_CERT_AUTHORITY_INVALID:1" in message
    assert canary not in message
    assert "ERR_UNKNOWN_SECRET_CODE" not in message


def test_http_error_statuses_are_allowlisted_and_sanitized(tmp_path: Path) -> None:
    canary = "https://user:pass@example.test/private?token=secret"
    (tmp_path / "chrome.log").write_text(
        "\n".join([
            f"Failed to load resource: the server responded with a status of 403 () {canary}",
            f"Failed to load resource: the server responded with a status of 404 () {canary}",
            f"Failed to load resource: the server responded with a status of 999 () {canary}",
        ]),
        encoding="utf-8",
    )
    summary = normal_chrome.http_error_statuses(tmp_path / "chrome.log")
    assert summary == {"403": 1, "404": 1}
    with pytest.raises(normal_chrome.NormalChromeError) as error:
        normal_chrome.require_complete_probe_session(tmp_path)
    message = str(error.value)
    assert "http_status=403:1,404:1" in message
    assert canary not in message
    assert "999" not in message


def test_network_error_hosts_are_allowlisted_and_sanitized(tmp_path: Path) -> None:
    canary = "https://user:pass@example.test/private?token=secret"
    (tmp_path / "chrome.log").write_text(
        "\n".join([
            f"Failed to load resource https://brunhild.challenges.cloudflare.com/x {canary}",
            f"Failed to load resource https://challenges.cloudflare.com/x {canary}",
            f"Failed to load resource https://challenge.buytea.xyz/x {canary}",
            f"Failed to load resource {canary}",
        ]),
        encoding="utf-8",
    )
    summary = normal_chrome.network_error_hosts(tmp_path / "chrome.log")
    assert summary == {
        "brunhild": 1,
        "cloudflare_challenge": 1,
        "challenge_site": 1,
        "unattributed": 1,
    }
    with pytest.raises(normal_chrome.NormalChromeError) as error:
        normal_chrome.require_complete_probe_session(tmp_path)
    message = str(error.value)
    assert "network_hosts=brunhild:1,cloudflare_challenge:1,challenge_site:1,unattributed:1" in message
    assert canary not in message


def test_capture_traffic_summary_distinguishes_unrecorded_posts_and_iframe_scope(
    tmp_path: Path,
) -> None:
    canary = "https://user:pass@example.test/private?token=secret"
    requests = [
        {
            "method": "POST",
            "url": "https://challenges.cloudflare.com/cdn-cgi/challenge-platform/h/g/fo/build/ray/session",
            "answeredMs": None,
            "version": "HTTP/2.0",
            "headers": [
                ["cookie", canary],
                ["content-encoding", "gzip"],
                ["content-type", "application/octet-stream"],
                ["content-length", "123"],
            ],
        },
        {
            "method": "POST",
            "url": "https://challenges.cloudflare.com/cdn-cgi/challenge-platform/h/g/fo/build/ray2/session2",
            "answeredMs": 2,
            "version": "HTTP/2.0",
            "headers": [
                ["content-type", "text/plain;charset=UTF-8"],
                ["content-length", "456"],
            ],
        },
        {
            "method": "POST",
            "url": "https://challenge.buytea.xyz/cdn-cgi/challenge-platform/h/g/fo/build/ray3/session3",
            "answeredMs": None,
            "version": "HTTP/1.1",
        },
        {"method": "GET", "url": canary, "version": "HTTP/1.1"},
        {"method": "POST", "url": canary, "version": "HTTP/1.1"},
    ]
    (tmp_path / "traffic.json").write_text(json.dumps({
        "connections": [
            {"host": "challenges.cloudflare.com", "alpn": "h2", "clientHello": canary},
            {"host": "challenge.buytea.xyz", "alpn": "http/1.1", "clientHello": canary},
            {"host": "example.test", "alpn": None, "clientHello": canary},
        ],
        "requests": requests,
        "body": canary,
    }), encoding="utf-8")
    for index, url in enumerate((
        "https://challenges.cloudflare.com/cdn-cgi/challenge-platform/h/g/turnstile",
        "https://challenge.buytea.xyz/resources/js-protected",
        canary,
    )):
        session = tmp_path / "sessions" / f"session-{index:04d}"
        session.mkdir(parents=True)
        (session / "session.json").write_text(json.dumps({
            "iframeUrl": url,
            "posts": [],
            "secret": canary,
        }), encoding="utf-8")

    summary = normal_chrome.capture_traffic_summary(tmp_path)
    assert summary == {
        "challenge_posts": 2,
        "challenge_posts_unanswered": 1,
        "site_posts": 1,
        "challenge_iframes": 1,
        "site_iframes": 1,
        "other_iframes": 1,
        "alpn_h2": 1,
        "alpn_http1": 1,
        "alpn_other": 1,
    }
    with pytest.raises(normal_chrome.NormalChromeError) as error:
        normal_chrome.require_complete_probe_session(tmp_path)
    message = str(error.value)
    assert "traffic_posts=challenge:2,pending:1,site:1" in message
    assert "iframe_hosts=challenge:1,site:1,other:1" in message
    assert "alpn=h2:1,http1:1,other:1" in message
    headers = normal_chrome.capture_challenge_post_header_summary(tmp_path)
    assert headers == {
        "encoding_gzip": 1,
        "encoding_br": 0,
        "encoding_zstd": 0,
        "encoding_deflate": 0,
        "encoding_identity": 1,
        "encoding_other": 0,
        "type_octet_stream": 1,
        "type_text_plain": 1,
        "type_form": 0,
        "type_json": 0,
        "type_other": 0,
        "max_content_length": 456,
    }
    assert "post_encoding=gzip:1,identity:1" in message
    assert "post_types=octet_stream:1,text_plain:1" in message
    assert "post_max_bytes=456" in message
    assert canary not in json.dumps(summary)
    assert canary not in json.dumps(headers)
    assert canary not in message


def test_session_note_summary_identifies_non_utf8_posts_without_raw_notes(
    tmp_path: Path,
) -> None:
    canary = "https://user:pass@example.test/private?token=secret"
    session = tmp_path / "sessions" / "session-0000"
    session.mkdir(parents=True)
    (session / "session.json").write_text(json.dumps({
        "complete": False,
        "posts": [],
        "notes": [
            "the POST body is not UTF-8",
            f"extracting the session params: {canary}",
            f"another private failure: {canary}",
        ],
    }), encoding="utf-8")

    summary = normal_chrome.capture_session_note_summary(tmp_path)
    assert summary == {
        "non_utf8_posts": 1,
        "extraction_errors": 1,
        "other_notes": 1,
    }
    with pytest.raises(normal_chrome.NormalChromeError) as error:
        normal_chrome.require_complete_probe_session(tmp_path)
    message = str(error.value)
    assert "session_notes=non_utf8:1,extraction:1,other:1" in message
    assert canary not in json.dumps(summary)
    assert canary not in message


def test_extraction_errors_are_reduced_to_fixed_component_categories(
    tmp_path: Path,
) -> None:
    canary = "https://user:pass@example.test/private?token=secret"
    session = tmp_path / "sessions" / "session-0000"
    session.mkdir(parents=True)
    reasons = [
        "expected one custom base64 alphabet, found 0",
        "expected one RSA modulus, found 0",
        "expected one seed marker write, found 0",
        "expected one XHR body encoder, found 0",
        "could not locate encoder's enclosing IIFE",
        "expected one VM-defined key transform, found 0",
        "decoding the initial VM program",
        "expected one first payload template, found 0",
        "the script installs no program runner",
        canary,
    ]
    (session / "session.json").write_text(json.dumps({
        "complete": False,
        "posts": [],
        "notes": [f"extracting the session params: {reason}" for reason in reasons],
    }), encoding="utf-8")

    summary = normal_chrome.capture_extraction_error_summary(tmp_path)
    assert summary == {
        "alphabet": 1,
        "modulus": 1,
        "seed_marker": 1,
        "body_encoder": 1,
        "encoder_root": 1,
        "key_transform": 1,
        "initial_program": 1,
        "payload_template": 1,
        "runner": 1,
        "other": 1,
    }
    with pytest.raises(normal_chrome.NormalChromeError) as error:
        normal_chrome.require_complete_probe_session(tmp_path)
    message = str(error.value)
    assert (
        "extraction_details=alphabet:1,modulus:1,seed_marker:1,"
        "body_encoder:1,encoder_root:1,key_transform:1,initial_program:1,"
        "payload_template:1,runner:1,other:1"
    ) in message
    assert canary not in json.dumps(summary)
    assert canary not in message


def test_runner_shape_summary_is_allowlisted_counted_and_sanitized(tmp_path: Path) -> None:
    canary = "https://user:pass@example.test/private?token=secret"
    session = tmp_path / "sessions" / "session-0000"
    session.mkdir(parents=True)
    shapes = (
        "function=2,arrow=3,member=4,identifier=5,return_call=6,"
        "new_machine=7,args4=8,numeric_entry=9,array_cells=10,"
        "declaration=11,constructor4=12,try_finally=13"
    )
    (session / "session.json").write_text(json.dumps({
        "complete": False,
        "notes": [
            f"extracting the session params: the script installs no program runner [{shapes}]",
            "extracting the session params: the script installs no program runner "
            f"[function=1,arrow=1,member=1,identifier=1,return_call=1,new_machine=1,"
            f"args4=1,numeric_entry=1,array_cells=1,declaration=1,constructor4=1,"
            f"try_finally=1,private={canary}]",
            f"another private failure: {canary}",
        ],
    }), encoding="utf-8")

    summary = normal_chrome.capture_runner_shape_summary(tmp_path)
    assert summary == {
        "function": 2,
        "arrow": 3,
        "member": 4,
        "identifier": 5,
        "return_call": 6,
        "new_machine": 7,
        "args4": 8,
        "numeric_entry": 9,
        "array_cells": 10,
        "declaration": 11,
        "constructor4": 12,
        "try_finally": 13,
    }
    assert normal_chrome.capture_runner_shape_summary(tmp_path / "missing") == {
        key: 0 for key in summary
    }
    with pytest.raises(normal_chrome.NormalChromeError) as error:
        normal_chrome.require_complete_probe_session(tmp_path)
    message = str(error.value)
    assert (
        "runner_shapes=function:2,arrow:3,member:4,identifier:5,return_call:6,"
        "new_machine:7,args4:8,numeric_entry:9,array_cells:10,"
        "declaration:11,constructor4:12,try_finally:13"
    ) in message
    assert canary not in json.dumps(summary)
    assert canary not in message
    assert "private=" not in message


def test_incomplete_error_without_chrome_log_reports_none(tmp_path: Path) -> None:
    assert normal_chrome.chrome_log_summary(tmp_path / "chrome.log") == {}
    with pytest.raises(normal_chrome.NormalChromeError) as error:
        normal_chrome.require_complete_probe_session(tmp_path)
    assert "console_log=none" in str(error.value)


@pytest.mark.asyncio
async def test_capture_retries_only_incomplete_sessions(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls = 0
    sleeps = []

    async def capture(*args: object, **kwargs: object) -> Path:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise normal_chrome.NormalChromeError("no complete probe session")
        return tmp_path / "complete"

    async def sleep(seconds: float) -> None:
        sleeps.append(seconds)

    monkeypatch.setattr(normal_chrome, "capture_normal_session", capture)
    monkeypatch.setattr(normal_chrome.asyncio, "sleep", sleep)
    result = await normal_chrome.capture_complete_with_retry(
        object(), TURNSTILE, tmp_path, chrome_path="chrome.exe", wait_seconds=1
    )
    assert result == tmp_path / "complete"
    assert calls == 2
    assert sleeps == [10.0]


@pytest.mark.asyncio
async def test_proxy_stops_even_when_chrome_process_cleanup_fails(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    class Proxy:
        address = "127.0.0.1:8080"
        stopped = False

        async def stop(self) -> None:
            self.stopped = True

    proxy = Proxy()

    class CaptureProxy:
        @classmethod
        async def start(cls, *args: object, **kwargs: object) -> Proxy:
            return proxy

    class Process:
        def poll(self) -> None:
            return None

        def terminate(self) -> None:
            raise RuntimeError("process cleanup failed")

    async def no_wait(seconds: float) -> None:
        return None

    monkeypatch.setattr(normal_chrome, "_find_chrome", lambda path: "chrome.exe")
    monkeypatch.setattr(normal_chrome, "_spawn_with_log", lambda *args: Process())
    monkeypatch.setattr(normal_chrome.asyncio, "sleep", no_wait)
    native = SimpleNamespace(CaptureProxy=CaptureProxy)

    with pytest.raises(RuntimeError, match="process cleanup failed"):
        await normal_chrome.capture_normal_session(
            native,
            TURNSTILE,
            tmp_path / "raw",
            chrome_path="chrome.exe",
            wait_seconds=1,
        )
    assert proxy.stopped is True


def test_clean_frame_uses_loopback_http_page_without_debugging_or_automation() -> None:
    source = Path(normal_chrome.__file__).read_text(encoding="utf-8")
    assert "data:text/html," not in source
    assert "127.0.0.1" in source
    assert "connect_over_cdp" not in source
    assert "--remote-debugging-port" not in source
    assert ".launch(" not in source
    document = normal_chrome.clean_frame_document(54321)
    assert "<script>" in document
    assert "54321" in document
    assert "cookieValueRead" in document
    assert normal_chrome.clean_frame_url(54321) == "http://127.0.0.1:54321/"


@pytest.mark.asyncio
async def test_loopback_receiver_waits_for_post_after_html_get() -> None:
    class Server:
        def __init__(self) -> None:
            self.calls = 0
            self.captured = None

        def handle_request(self) -> None:
            self.calls += 1
            if self.calls == 2:
                self.captured = {"profile": {"properties": {"d.cookie": {"string": ""}}}}

    server = Server()
    result = await normal_chrome.receive_clean_frame(server)
    assert result == server.captured
    assert server.calls == 2


def test_clean_frame_arguments_do_not_enable_debugging_or_automation() -> None:
    arguments = normal_chrome.chrome_arguments(
        "chrome.exe",
        user_data_dir=Path("isolated-profile"),
        target="about:blank",
    )
    assert "--remote-debugging-port" not in " ".join(arguments)
    assert "--proxy-server" not in " ".join(arguments)
    assert "--no-sandbox" in arguments
    for forbidden in ("--enable-automation", "--headless"):
        assert forbidden not in arguments


@pytest.mark.parametrize(
    ("donor", "match"),
    [
        (answers(true=True), "webdriver=true"),
        (answers(missing=True), "webdriver=false"),
        ({"probes": {}}, "webdriver=false"),
        (
            {"probes": {"2": {"fields": {GROUPS: {"T": [], "F": "n.webdriver"}}}}},
            "webdriver=false",
        ),
    ],
)
def test_donor_webdriver_gate_rejects_true_or_missing(
    donor: dict[str, object], match: str
) -> None:
    with pytest.raises(normal_chrome.NormalChromeError, match=match):
        normal_chrome.require_clean_donor(donor)
    assert normal_chrome.require_clean_donor(answers()) is None


@pytest.mark.parametrize("value", [True, None, "false", 0])
def test_clean_frame_requires_explicit_boolean_webdriver_false(value: object) -> None:
    with pytest.raises(normal_chrome.NormalChromeError, match="webdriver=false"):
        normal_chrome.require_clean_frame(clean_frame(value))
    assert normal_chrome.require_clean_frame(clean_frame())["webdriver"] is False


def test_clean_frame_still_rejects_cookie_values() -> None:
    frame = clean_frame()
    frame["properties"]["d.cookie"] = {"string": "cookie-secret"}  # type: ignore[index]
    with pytest.raises(ValueError, match="d.cookie"):
        normal_chrome.require_clean_frame(frame)


def test_compose_profile_uses_two_answers_and_inline_headed_clean_frame() -> None:
    turnstile = base_profile()
    challenge = base_profile()
    frame = clean_frame()

    profile = normal_chrome.compose_candidate_profile(
        turnstile,
        challenge,
        answers(),
        answers(),
        frame,
    )

    assert profile["answers"] == "turnstile-answers.json"
    assert profile["challenge_page_answers"] == "challenge-page-answers.json"
    assert profile["jsd_clean_frame"] == frame
    note = profile["jsd_profile_note"]
    assert isinstance(note, str)
    for required in ("headed (not headless)", "loopback", "without CDP", "webdriver=false", "BuyTea", "experimental"):
        assert required in note


def test_compose_profile_rejects_mismatched_transports() -> None:
    challenge = base_profile()
    challenge["transport"] = {"headers": {"user-agent": "different"}}
    with pytest.raises(normal_chrome.NormalChromeError, match="transport"):
        normal_chrome.compose_candidate_profile(
            base_profile(), challenge, answers(), answers(), clean_frame()
        )


def test_compose_profile_allows_target_specific_request_variation() -> None:
    turnstile = base_profile()
    turnstile["transport"] = {
        "profile": "chrome_capture_160",
        "platform": "windows",
        "headers": {"user-agent": "same"},
        "requests": {"headers": {"navigation": []}, "weights": {"0": 256}},
        "client_hello": "connection-A",
    }
    challenge = base_profile()
    challenge["transport"] = {
        "profile": "chrome_capture_160",
        "platform": "windows",
        "headers": {"user-agent": "same"},
        "requests": {"headers": {"challenge_post": []}, "weights": {"1": 220}},
        "client_hello": "connection-B",
    }
    profile = normal_chrome.compose_candidate_profile(
        turnstile, challenge, answers(), answers(), clean_frame()
    )
    assert profile["answers"] == "turnstile-answers.json"


class FakeCookie:
    name = "__jsl_clearance"
    domain = "challenge.buytea.xyz"
    path = "/"


class FakeClearance:
    clearance = "clearance-secret-canary"
    cookies = [FakeCookie()]


class FakeResponse:
    def __init__(self, status: int = 200, body: str = "ordinary page") -> None:
        self.status = status
        self.url = CHALLENGE
        self._body = body

    def text(self) -> str:
        return self._body


class FakeOutcome:
    def __init__(self, cleared: bool) -> None:
        self.is_cleared = cleared
        self.clearance = FakeClearance() if cleared else None
        self.token = None


class FakeBrowser:
    behavior = {"token": "turnstile-token-canary", "status": 200, "body": "ordinary page"}
    constructions: list[tuple[object, object]] = []
    cleared_gets = 0

    @classmethod
    def from_json(
        cls,
        profile: dict[str, object],
        turnstile_answers: object = None,
        challenge_answers: object = None,
    ) -> "FakeBrowser":
        cls.constructions.append((turnstile_answers, challenge_answers))
        return cls(turnstile_answers is not None, challenge_answers is not None)

    def __init__(self, has_turnstile: bool, has_challenge: bool) -> None:
        self.has_turnstile = has_turnstile
        self.has_challenge = has_challenge

    async def solve_turnstile(self, url: str, **kwargs: object) -> str:
        assert url == TURNSTILE
        if not self.has_turnstile:
            raise RuntimeError("fresh control rejected")
        token = self.behavior["token"]
        if not isinstance(token, str) or not token:
            raise RuntimeError("empty token")
        return token

    async def solve(self, url: str, **kwargs: object) -> FakeOutcome:
        assert url == CHALLENGE
        if not self.has_challenge:
            raise RuntimeError("fresh control rejected")
        return FakeOutcome(True)

    async def get_cleared(self, url: str, clearance: object) -> FakeResponse:
        assert url == CHALLENGE
        assert isinstance(clearance, FakeClearance)
        type(self).cleared_gets += 1
        return FakeResponse(self.behavior["status"], self.behavior["body"])


class FakeNative:
    Browser = FakeBrowser
    Options = lambda self: object()


@pytest.mark.asyncio
async def test_native_acceptance_requires_both_protocols_and_fresh_controls() -> None:
    FakeBrowser.constructions = []
    FakeBrowser.cleared_gets = 0
    FakeBrowser.behavior = {"token": "turnstile-token-canary", "status": 200, "body": "ordinary page"}

    evidence = await normal_chrome.validate_native_candidate(
        FakeNative(), base_profile(), answers(), answers(), timeout=5
    )

    assert evidence["turnstile"]["token_nonempty"] is True
    assert evidence["turnstile"]["negative_control"] == "PASS"
    assert evidence["challenge_page"]["get_cleared_status"] == 200
    assert evidence["challenge_page"]["negative_control"] == "PASS"
    assert len(FakeBrowser.constructions) == 4
    assert FakeBrowser.constructions[0][0] is not None
    assert FakeBrowser.constructions[1] == (None, None)
    assert FakeBrowser.constructions[3] == (None, None)
    assert FakeBrowser.cleared_gets == 1
    serialized = json.dumps(evidence)
    assert "turnstile-token-canary" not in serialized
    assert "clearance-secret-canary" not in serialized


@pytest.mark.asyncio
async def test_turnstile_only_acceptance_skips_challenge_browser_and_evidence() -> None:
    FakeBrowser.constructions = []
    FakeBrowser.cleared_gets = 0
    FakeBrowser.behavior = {"token": "secret", "status": 200, "body": "ordinary page"}

    evidence = await normal_chrome.validate_native_candidate(
        FakeNative(),
        base_profile(),
        answers(),
        None,
        timeout=5,
        protocol="turnstile",
    )

    assert set(evidence) == {"turnstile"}
    assert len(FakeBrowser.constructions) == 2
    assert FakeBrowser.constructions[0][0] is not None
    assert FakeBrowser.constructions[0][1] is None
    assert FakeBrowser.constructions[1] == (None, None)
    assert FakeBrowser.cleared_gets == 0


@pytest.mark.asyncio
async def test_challenge_only_acceptance_skips_turnstile_browser_and_evidence() -> None:
    FakeBrowser.constructions = []
    FakeBrowser.cleared_gets = 0
    FakeBrowser.behavior = {"token": "secret", "status": 200, "body": "ordinary page"}

    evidence = await normal_chrome.validate_native_candidate(
        FakeNative(),
        base_profile(),
        None,
        answers(),
        timeout=5,
        protocol="challenge_page",
    )

    assert set(evidence) == {"challenge_page"}
    assert len(FakeBrowser.constructions) == 2
    assert FakeBrowser.constructions[0][0] is None
    assert FakeBrowser.constructions[0][1] is not None
    assert FakeBrowser.constructions[1] == (None, None)
    assert FakeBrowser.cleared_gets == 1


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("protocol", "failing_protocol", "category", "expected_category"),
    [
        ("turnstile", "turnstile", "RejectedError", "RejectedError"),
        ("challenge_page", "challenge_page", "NetworkError", "NetworkError"),
        ("both", "turnstile", "TimeoutError", "TimeoutError"),
        ("both", "challenge_page", "NetworkError", "NetworkError"),
        ("turnstile", "turnstile", "RuntimeError", "NativeError"),
    ],
)
async def test_native_acceptance_preserves_only_safe_error_category_and_protocol(
    protocol: str,
    failing_protocol: str,
    category: str,
    expected_category: str,
) -> None:
    error_type = type(category, (RuntimeError,), {})
    sensitive = "https://user:pass@example.test/private?token=secret cookie-secret response-body"

    class FailingBrowser(FakeBrowser):
        async def solve_turnstile(self, url: str, **kwargs: object) -> str:
            if failing_protocol == "turnstile":
                raise error_type(sensitive)
            return await super().solve_turnstile(url, **kwargs)

        async def solve(self, url: str, **kwargs: object) -> FakeOutcome:
            if failing_protocol == "challenge_page":
                raise error_type(sensitive)
            return await super().solve(url, **kwargs)

    native = type("Native", (), {"Browser": FailingBrowser, "Options": lambda self: object()})
    FakeBrowser.behavior = {"token": "secret", "status": 200, "body": "ordinary page"}
    with pytest.raises(normal_chrome.NormalChromeError) as error:
        await normal_chrome.validate_native_candidate(
            native(),
            base_profile(),
            answers() if protocol in {"both", "turnstile"} else None,
            answers() if protocol in {"both", "challenge_page"} else None,
            timeout=5,
            protocol=protocol,
        )
    assert str(error.value) == f"{failing_protocol}: {expected_category}"
    for leaked in ("https://", "user:pass", "token=secret", "cookie-secret", "response-body"):
        assert leaked not in str(error.value)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "behavior",
    [
        {"token": "", "status": 200, "body": "ordinary page"},
        {"token": "secret", "status": 403, "body": "ordinary page"},
        {"token": "secret", "status": 200, "body": "   "},
        {"token": "secret", "status": 200, "body": "Just a moment"},
    ],
)
async def test_native_acceptance_fails_closed_for_invalid_positive_evidence(
    behavior: dict[str, object],
) -> None:
    FakeBrowser.behavior = behavior
    with pytest.raises(normal_chrome.NormalChromeError):
        await normal_chrome.validate_native_candidate(
            FakeNative(), base_profile(), answers(), answers(), timeout=5
        )


@pytest.mark.asyncio
async def test_fresh_turnstile_control_success_rejects_candidate() -> None:
    class NegativeAccepted(FakeBrowser):
        async def solve_turnstile(self, url: str, **kwargs: object) -> str:
            return "fresh-control-token-canary"

    native = type("Native", (), {"Browser": NegativeAccepted, "Options": lambda self: object()})
    with pytest.raises(normal_chrome.NormalChromeError, match="negative"):
        await normal_chrome.validate_native_candidate(
            native(), base_profile(), answers(), answers(), timeout=5
        )


@pytest.mark.asyncio
async def test_fresh_challenge_control_success_rejects_candidate() -> None:
    FakeBrowser.behavior = {"token": "secret", "status": 200, "body": "ordinary page"}

    class NegativeAccepted(FakeBrowser):
        async def solve(self, url: str, **kwargs: object) -> FakeOutcome:
            if not self.has_challenge:
                return FakeOutcome(True)
            return FakeOutcome(True)

    native = type("Native", (), {"Browser": NegativeAccepted, "Options": lambda self: object()})
    with pytest.raises(normal_chrome.NormalChromeError, match="negative"):
        await normal_chrome.validate_native_candidate(
            native(), base_profile(), answers(), answers(), timeout=5
        )


@pytest.mark.asyncio
async def test_fresh_challenge_token_outcome_rejects_candidate() -> None:
    FakeBrowser.behavior = {"token": "secret", "status": 200, "body": "ordinary page"}

    class NegativeToken(FakeBrowser):
        async def solve(self, url: str, **kwargs: object) -> object:
            if not self.has_challenge:
                return SimpleNamespace(
                    is_cleared=False,
                    clearance=None,
                    token="fresh-challenge-token-canary",
                )
            return FakeOutcome(True)

    native = type("Native", (), {"Browser": NegativeToken, "Options": lambda self: object()})
    with pytest.raises(normal_chrome.NormalChromeError, match="negative"):
        await normal_chrome.validate_native_candidate(
            native(), base_profile(), answers(), answers(), timeout=5
        )


def install_single_protocol_fakes(
    monkeypatch: pytest.MonkeyPatch,
    *,
    reject: bool = False,
) -> dict[str, object]:
    events: dict[str, object] = {
        "captures": [],
        "frames": 0,
        "generated": [],
        "validations": [],
    }

    async def capture(native: object, url: str, capture_dir: Path, **kwargs: object) -> Path:
        events["captures"].append(url)  # type: ignore[union-attr]
        capture_dir.mkdir(parents=True)
        (capture_dir / "raw-session-body.txt").write_text("raw-secret", encoding="utf-8")
        return capture_dir

    async def frame(*args: object, **kwargs: object) -> dict[str, object]:
        events["frames"] += 1  # type: ignore[operator]
        return clean_frame()

    def generate(capture_dir: Path, **kwargs: object) -> object:
        events["generated"].append(capture_dir)  # type: ignore[union-attr]
        return generated(base_profile(), answers())

    async def validate(
        native: object,
        profile: dict[str, object],
        turnstile_answers: object,
        challenge_answers: object,
        **kwargs: object,
    ) -> dict[str, object]:
        events["validations"].append({
            "turnstile_answers": turnstile_answers,
            "challenge_answers": challenge_answers,
            "protocol": kwargs["protocol"],
        })  # type: ignore[union-attr]
        if reject:
            raise normal_chrome.NormalChromeError("native acceptance rejected")
        selected = kwargs["protocol"]
        return {selected: {"native_acceptance": "PASS", "negative_control": "PASS"}}

    monkeypatch.setattr(normal_chrome, "capture_complete_with_retry", capture)
    monkeypatch.setattr(normal_chrome, "capture_clean_frame", frame)
    monkeypatch.setattr(normal_chrome.NativeCapture, "generate_profile", generate)
    monkeypatch.setattr(normal_chrome, "validate_native_candidate", validate)
    return events


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("protocol", "url", "expected_files", "frame_calls"),
    [
        (
            "turnstile",
            TURNSTILE,
            {"profile.json", "turnstile-answers.json", "evidence.json"},
            0,
        ),
        (
            "challenge_page",
            CHALLENGE,
            {"profile.json", "challenge-page-answers.json", "clean-frame.json", "evidence.json"},
            1,
        ),
    ],
)
async def test_single_protocol_candidate_isolates_capture_generation_and_files(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    protocol: str,
    url: str,
    expected_files: set[str],
    frame_calls: int,
) -> None:
    events = install_single_protocol_fakes(monkeypatch)
    output = tmp_path / "candidate"

    evidence = await normal_chrome.run_candidate(
        output,
        native=object(),
        chrome_path="chrome.exe",
        protocol=protocol,
    )

    assert events["captures"] == [url]
    assert events["frames"] == frame_calls
    assert len(events["generated"]) == 1  # type: ignore[arg-type]
    assert {path.name for path in output.iterdir()} == expected_files
    assert list(tmp_path.iterdir()) == [output]
    assert evidence["protocol"] == protocol
    assert set(evidence["sha256"]) == expected_files - {"evidence.json"}
    validation = events["validations"][0]  # type: ignore[index]
    assert validation["protocol"] == protocol
    if protocol == "turnstile":
        assert validation["turnstile_answers"] is not None
        assert validation["challenge_answers"] is None
        assert "clean_frame" not in evidence
    else:
        assert validation["turnstile_answers"] is None
        assert validation["challenge_answers"] is not None
        assert evidence["clean_frame"]["webdriver"] is False
    profile = json.loads((output / "profile.json").read_text(encoding="utf-8"))
    if protocol == "turnstile":
        assert profile["answers"] == "turnstile-answers.json"
        assert "challenge_page_answers" not in profile
        assert "jsd_clean_frame" not in profile
        assert "jsd_profile_note" not in profile
    else:
        assert "answers" not in profile
        assert profile["challenge_page_answers"] == "challenge-page-answers.json"
        assert isinstance(profile["jsd_clean_frame"], dict)


@pytest.mark.asyncio
@pytest.mark.parametrize("protocol", ["turnstile", "challenge_page"])
async def test_single_protocol_failure_cleans_raw_and_emits_no_candidate(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, protocol: str
) -> None:
    install_single_protocol_fakes(monkeypatch, reject=True)
    output = tmp_path / "candidate"
    with pytest.raises(normal_chrome.NormalChromeError, match="native_acceptance"):
        await normal_chrome.run_candidate(
            output,
            native=object(),
            chrome_path="chrome.exe",
            protocol=protocol,
        )
    assert not output.exists()
    assert list(tmp_path.iterdir()) == []


@pytest.mark.asyncio
async def test_run_candidate_emits_only_five_sanitized_files_and_cleans_raw(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    captures: list[tuple[str, Path]] = []
    raw_canary = "raw-session-body-ca-canary"

    async def capture(native: object, url: str, capture_dir: Path, **kwargs: object) -> Path:
        captures.append((url, capture_dir))
        capture_dir.mkdir(parents=True)
        (capture_dir / "session-body.txt").write_text(raw_canary, encoding="utf-8")
        (capture_dir / "ca-key.der").write_bytes(b"private-ca")
        (capture_dir / "chrome.log").write_text(raw_canary, encoding="utf-8")
        return capture_dir

    async def frame(*args: object, **kwargs: object) -> dict[str, object]:
        return clean_frame()

    donors = [answers(), answers()]
    profiles = [base_profile(), base_profile()]

    def generate(capture_dir: Path, **kwargs: object) -> object:
        return generated(profiles.pop(0), donors.pop(0))

    async def validate(*args: object, **kwargs: object) -> dict[str, object]:
        return {
            "turnstile": {"native_acceptance": "PASS", "negative_control": "PASS"},
            "challenge_page": {
                "native_acceptance": "PASS",
                "get_cleared_status": 200,
                "negative_control": "PASS",
            },
        }

    monkeypatch.setattr(normal_chrome, "capture_normal_session", capture)
    monkeypatch.setattr(normal_chrome, "capture_clean_frame", frame)
    monkeypatch.setattr(normal_chrome.NativeCapture, "generate_profile", generate)
    monkeypatch.setattr(normal_chrome, "validate_native_candidate", validate)
    output = tmp_path / "candidate"

    evidence = await normal_chrome.run_candidate(output, native=object(), chrome_path="chrome.exe")

    assert [url for url, _ in captures] == [TURNSTILE, CHALLENGE]
    assert captures[0][1] != captures[1][1]
    assert {path.name for path in output.iterdir()} == {
        "profile.json",
        "turnstile-answers.json",
        "challenge-page-answers.json",
        "clean-frame.json",
        "evidence.json",
    }
    assert evidence["raw_capture_cleaned"] is True
    assert evidence["raw_artifacts_emitted"] is False
    assert list(tmp_path.iterdir()) == [output]
    serialized = "\n".join(path.read_text(encoding="utf-8") for path in output.iterdir())
    assert raw_canary not in serialized
    assert "private-ca" not in serialized
    profile = json.loads((output / "profile.json").read_text(encoding="utf-8"))
    assert isinstance(profile["jsd_clean_frame"], dict)


@pytest.mark.asyncio
async def test_any_failure_cleans_raw_and_emits_no_candidate(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    async def capture(native: object, url: str, capture_dir: Path, **kwargs: object) -> Path:
        capture_dir.mkdir(parents=True)
        (capture_dir / "raw-session.json").write_text("secret", encoding="utf-8")
        return capture_dir

    async def frame(*args: object, **kwargs: object) -> dict[str, object]:
        return clean_frame()

    monkeypatch.setattr(normal_chrome, "capture_normal_session", capture)
    monkeypatch.setattr(normal_chrome, "capture_clean_frame", frame)
    monkeypatch.setattr(
        normal_chrome.NativeCapture,
        "generate_profile",
        lambda *args, **kwargs: generated(base_profile(), answers()),
    )

    async def reject(*args: object, **kwargs: object) -> None:
        raise normal_chrome.NormalChromeError("negative control accepted")

    monkeypatch.setattr(normal_chrome, "validate_native_candidate", reject)
    output = tmp_path / "candidate"
    with pytest.raises(normal_chrome.NormalChromeError):
        await normal_chrome.run_candidate(output, native=object(), chrome_path="chrome.exe")
    assert not output.exists()
    assert list(tmp_path.iterdir()) == []


@pytest.mark.asyncio
async def test_failure_reports_only_a_safe_stage_label(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    async def fail(*args: object, **kwargs: object) -> None:
        raise RuntimeError("raw-url-canary cookie-secret-canary")

    monkeypatch.setattr(normal_chrome, "capture_normal_session", fail)
    output = tmp_path / "candidate"
    with pytest.raises(normal_chrome.NormalChromeError) as error:
        await normal_chrome.run_candidate(output, native=object(), chrome_path="chrome.exe")
    assert "turnstile_capture" in str(error.value)
    assert "raw-url-canary" not in str(error.value)
    assert "cookie-secret-canary" not in str(error.value)
    assert not output.exists()


def test_cli_failure_is_nonzero_and_sanitized(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    async def fail(*args: object, **kwargs: object) -> None:
        raise RuntimeError("turnstile-token-canary clearance-secret-canary")

    monkeypatch.setattr(normal_chrome, "run_candidate", fail)
    output = tmp_path / "candidate"
    result = normal_chrome.main(["--execute", "--output", str(output)])
    captured = capsys.readouterr()
    assert result != 0
    assert json.loads(captured.out)["status"] == "FAILED"
    assert "turnstile-token-canary" not in captured.out + captured.err
    assert "clearance-secret-canary" not in captured.out + captured.err
    assert not output.exists()
