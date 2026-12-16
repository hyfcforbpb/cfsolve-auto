"""Pure-offline contracts for the direct normal-Chrome A/B probe.

These tests were authored before the implementation (RED).  Their execution is
intentionally delegated to GitHub Actions; no local browser or network is used.
"""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

from tools.profile_lab import direct_chrome_probe as probe


CANARY = "https://user:pass@example.test/private?token=secret cookie-secret body-secret"
BOOLEAN_FIELDS = (
    "navigator_webdriver",
    "iframe_present",
    "cf_turnstile_response_nonempty",
    "challenge_markers_present",
    "normal_body_nonempty",
)


def metadata(**changes: object) -> dict[str, object]:
    value: dict[str, object] = {
        "navigator_webdriver": False,
        "iframe_present": True,
        "cf_turnstile_response_nonempty": False,
        "challenge_markers_present": True,
        "normal_body_nonempty": False,
        "host_category": "challenge_site",
    }
    value.update(changes)
    return value


def visual_metadata(**changes: object) -> dict[str, object]:
    value: dict[str, object] = {
        "ocr_nonempty": True,
        "turnstile_success_marker": False,
        "challenge_markers_present": False,
        "network_error_marker": False,
        "normal_text_present": True,
    }
    value.update(changes)
    return value


def test_cli_is_fail_closed_without_explicit_execute(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def unexpected(*args: object, **kwargs: object) -> None:
        raise AssertionError("execution reached without --execute")

    monkeypatch.setattr(probe, "run_probe", unexpected)
    with pytest.raises(SystemExit) as error:
        probe.main([])
    assert error.value.code == 2


def test_cli_defaults_to_turnstile_and_supports_challenge_page(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    selected: list[str] = []
    observations: list[object] = []

    def succeed(**kwargs: object) -> dict[str, object]:
        selected.append(str(kwargs["protocol"]))
        observations.append(kwargs["observation"])
        return {"status": "OBSERVED", "protocol": kwargs["protocol"], "metadata": metadata()}

    monkeypatch.setattr(probe, "run_probe", succeed)
    assert probe.main(["--execute", "--chrome", "chrome"]) == 0
    assert probe.main([
        "--execute",
        "--chrome",
        "chrome",
        "--protocol",
        "challenge_page",
    ]) == 0
    assert selected == ["turnstile", "challenge_page"]
    assert observations == ["cdp", "cdp"]
    first_output = json.loads(capsys.readouterr().out.splitlines()[0])
    assert first_output["protocol"] == "turnstile"
    assert first_output["status"] == "OBSERVED"


def test_cli_supports_explicit_visual_observation(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    observed: dict[str, object] = {}

    def succeed(**kwargs: object) -> dict[str, object]:
        observed.update(kwargs)
        return {"status": "OBSERVED", "metadata": visual_metadata()}

    monkeypatch.setattr(probe, "run_probe", succeed)
    assert probe.main([
        "--execute",
        "--chrome",
        "chrome",
        "--observation",
        "visual",
    ]) == 0
    assert observed["observation"] == "visual"
    output = json.loads(capsys.readouterr().out)
    assert output["status"] == "OBSERVED"
    assert output["status"] != "PASS"


def test_chrome_is_normal_headed_direct_with_ephemeral_debug_port() -> None:
    arguments = probe.chrome_arguments(
        "chrome",
        user_data_dir=Path("isolated-profile"),
        target=probe.TURNSTILE_URL,
        debug=True,
    )
    assert arguments[0] == "chrome"
    assert arguments[-1] == probe.TURNSTILE_URL
    assert "--remote-debugging-port=0" in arguments
    assert "--no-sandbox" in arguments  # isolated maintenance runner only
    assert f"--user-data-dir={Path('isolated-profile')}" in arguments
    joined = " ".join(arguments)
    for forbidden in (
        "--enable-automation",
        "--headless",
        "--proxy-server",
        "--remote-debugging-port=9222",
    ):
        assert forbidden not in joined


def test_visual_chrome_arguments_have_no_cdp_or_automation_surface() -> None:
    arguments = probe.chrome_arguments(
        "chrome",
        user_data_dir=Path("visual-profile"),
        target=probe.TURNSTILE_URL,
        debug=False,
    )
    joined = " ".join(arguments)
    assert "remote-debugging" not in joined
    for forbidden in ("--enable-automation", "--headless", "--proxy-server"):
        assert forbidden not in joined
    assert arguments[-1] == probe.TURNSTILE_URL


def test_probe_uses_subprocess_and_raw_cdp_not_browser_automation() -> None:
    source = Path(probe.__file__).read_text(encoding="utf-8")
    assert "subprocess.Popen" in source
    assert "websocket.create_connection" in source
    assert "DevToolsActivePort" in source
    assert '"/json/list"' in source
    assert '"Runtime.evaluate"' in source
    for forbidden in (
        "playwright",
        ".launch(",
        "connect_over_cdp",
        "CaptureProxy",
        "--enable-automation",
        "--headless",
        "--proxy-server",
    ):
        assert forbidden not in source


def test_raw_cdp_runtime_evaluate_returns_only_fixed_metadata(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Socket:
        def __init__(self) -> None:
            self.requests: list[dict[str, object]] = []
            self.closed = False
            self.timeouts: list[float] = []

        def settimeout(self, timeout: float) -> None:
            self.timeouts.append(timeout)

        def send(self, payload: str) -> None:
            self.requests.append(json.loads(payload))

        def recv(self) -> str:
            value = metadata(
                url=CANARY,
                body=CANARY,
                Cookie=CANARY,
                token="turnstile-token-secret",
            )
            return json.dumps({"id": 1, "result": {"result": {"value": value}}})

        def close(self) -> None:
            self.closed = True

    socket = Socket()
    monkeypatch.setattr(probe, "_create_websocket", lambda *args: socket)
    result = probe._collect_metadata("ws://127.0.0.1:12345/devtools/page/id", timeout=1)

    assert result == metadata()
    assert socket.closed is True
    assert len(socket.requests) == 1
    request = socket.requests[0]
    assert request["method"] == "Runtime.evaluate"
    assert request["params"]["returnByValue"] is True  # type: ignore[index]
    assert request["params"]["expression"] == probe.METADATA_EXPRESSION  # type: ignore[index]
    serialized = json.dumps(result)
    assert set(result) == set(metadata())
    for secret in (CANARY, "turnstile-token-secret"):
        assert secret not in serialized


def test_raw_websocket_is_loopback_direct_and_uses_a_clean_handshake(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    observed: dict[str, object] = {}
    connection = object()

    def connect(url: str, **kwargs: object) -> object:
        observed["url"] = url
        observed.update(kwargs)
        return connection

    monkeypatch.setitem(
        sys.modules,
        "websocket",
        SimpleNamespace(create_connection=connect),
    )
    assert probe._create_websocket("ws://127.0.0.1:12345/devtools/page/id", 1) is connection
    assert observed["http_no_proxy"] == ["127.0.0.1", "localhost"]
    assert observed["suppress_origin"] is True
    assert observed["timeout"] == 1


@pytest.mark.parametrize("field", BOOLEAN_FIELDS)
@pytest.mark.parametrize("invalid", [None, 0, 1, "false"])
def test_metadata_requires_real_booleans(field: str, invalid: object) -> None:
    with pytest.raises(probe.DirectChromeProbeError, match="metadata_invalid"):
        probe.sanitize_metadata(metadata(**{field: invalid}))


def test_metadata_host_category_is_an_allowlist_not_a_hostname() -> None:
    assert probe.sanitize_metadata(metadata(navigator_webdriver=True))["navigator_webdriver"] is True
    for category in ("challenge_site", "cloudflare_challenge", "loopback", "other"):
        assert probe.sanitize_metadata(metadata(host_category=category))["host_category"] == category
    for invalid in ("challenge.buytea.xyz", CANARY, "", None):
        with pytest.raises(probe.DirectChromeProbeError, match="metadata_invalid"):
            probe.sanitize_metadata(metadata(host_category=invalid))


def test_metadata_expression_reduces_sensitive_values_inside_the_page() -> None:
    expression = probe.METADATA_EXPRESSION
    assert "navigator.webdriver" in expression
    assert 'querySelector("iframe")' in expression
    assert 'name="cf-turnstile-response"' in expression
    assert "location.hostname" in expression
    for forbidden in ("document.cookie", "location.href", "document.URL"):
        assert forbidden not in expression


def test_devtools_active_port_parser_accepts_only_a_numeric_port(tmp_path: Path) -> None:
    (tmp_path / "DevToolsActivePort").write_text(
        "12345\n/devtools/browser/private-id\n", encoding="utf-8"
    )
    assert probe._read_devtools_port(tmp_path) == 12345
    (tmp_path / "DevToolsActivePort").write_text(CANARY, encoding="utf-8")
    assert probe._read_devtools_port(tmp_path) is None
    (tmp_path / "DevToolsActivePort").write_text("0\n", encoding="utf-8")
    assert probe._read_devtools_port(tmp_path) is None


def test_visual_metadata_is_fixed_booleans_and_never_returns_ocr() -> None:
    raw_ocr = (
        "Success verified just a moment checking your browser verify you are human "
        f"cf-chl this site can't be reached ERR_FAILED access denied 403 429 {CANARY}"
    )
    result = probe.visual_metadata_from_ocr(raw_ocr)
    assert result == visual_metadata(
        turnstile_success_marker=True,
        challenge_markers_present=True,
        network_error_marker=True,
        normal_text_present=False,
    )
    assert all(type(value) is bool for value in result.values())
    serialized = json.dumps(result)
    assert CANARY not in serialized
    assert raw_ocr not in serialized

    normal = probe.visual_metadata_from_ocr("Verified ordinary page")
    assert normal["turnstile_success_marker"] is True
    assert normal["normal_text_present"] is True
    assert normal["challenge_markers_present"] is False
    assert normal["network_error_marker"] is False
    assert probe.visual_metadata_from_ocr(" \n") == visual_metadata(
        ocr_nonempty=False,
        normal_text_present=False,
    )


def test_visual_capture_uses_bounded_subprocess_and_deletes_source_image(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    screenshot = tmp_path / "visual.png"
    calls: list[tuple[list[str], dict[str, object]]] = []

    def run(arguments: list[str], **kwargs: object) -> SimpleNamespace:
        calls.append((arguments, kwargs))
        if arguments[0] == "import":
            screenshot.write_bytes(b"raw-image-secret-canary")
            return SimpleNamespace(returncode=0, stdout=None)
        assert arguments[0] == "tesseract"
        assert screenshot.exists()
        return SimpleNamespace(
            returncode=0,
            stdout=f"Verified ordinary page {CANARY}".encode("utf-8"),
        )

    monkeypatch.setattr(probe.subprocess, "run", run)
    result = probe._collect_visual_metadata(
        tmp_path,
        probe.time.monotonic() + 5,
    )

    assert result["ocr_nonempty"] is True
    assert result["turnstile_success_marker"] is True
    assert result["normal_text_present"] is True
    assert not screenshot.exists()
    assert CANARY not in json.dumps(result)
    assert [call[0] for call in calls] == [
        ["import", "-window", "root", str(screenshot)],
        ["tesseract", str(screenshot), "stdout"],
    ]
    for index, (_, kwargs) in enumerate(calls):
        assert isinstance(kwargs["timeout"], float)
        assert kwargs["timeout"] > 0
        assert kwargs["stdin"] is probe.subprocess.DEVNULL
        assert kwargs["stderr"] is probe.subprocess.DEVNULL
        assert kwargs["shell"] is False
        assert kwargs["check"] is False
        expected_stdout = probe.subprocess.DEVNULL if index == 0 else probe.subprocess.PIPE
        assert kwargs["stdout"] is expected_stdout


def test_visual_subprocess_timeout_is_safe_and_deletes_source_image(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    screenshot = tmp_path / "visual.png"

    def timeout(arguments: list[str], **kwargs: object) -> None:
        screenshot.write_bytes(b"raw-image-secret-canary")
        raise subprocess.TimeoutExpired(arguments, float(kwargs["timeout"]))

    monkeypatch.setattr(probe.subprocess, "run", timeout)
    with pytest.raises(probe.DirectChromeProbeError, match="visual_timeout") as error:
        probe._collect_visual_metadata(tmp_path, probe.time.monotonic() + 5)
    assert not screenshot.exists()
    assert CANARY not in str(error.value)


def test_visual_run_never_calls_cdp_and_reports_observed_not_pass(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Process:
        def __init__(self) -> None:
            self.returncode: int | None = None
            self.terminated = False

        def poll(self) -> int | None:
            return self.returncode

        def terminate(self) -> None:
            self.terminated = True

        def kill(self) -> None:
            self.returncode = -9

        def wait(self, timeout: float) -> int:
            self.returncode = 0
            return 0

    process = Process()
    observed: dict[str, object] = {}

    def spawn(arguments: list[str]) -> Process:
        observed["arguments"] = arguments
        profile = Path(arguments[1].split("=", 1)[1])
        observed["temporary_root"] = profile.parent
        return process

    def unexpected(*args: object) -> None:
        raise AssertionError("visual observation reached a CDP helper")

    monkeypatch.setattr(probe, "_find_chrome", lambda path: "chrome")
    monkeypatch.setattr(probe, "_spawn", spawn)
    monkeypatch.setattr(probe, "_wait_before_evaluation", lambda *args: None)
    monkeypatch.setattr(probe, "_wait_for_devtools", unexpected)
    monkeypatch.setattr(probe, "_wait_for_page", unexpected)
    monkeypatch.setattr(probe, "_collect_metadata", unexpected)
    monkeypatch.setattr(
        probe,
        "_collect_visual_metadata",
        lambda *args: visual_metadata(turnstile_success_marker=True),
    )

    result = probe.run_probe(
        chrome_path="chrome",
        observation="visual",
        wait_seconds=0,
    )

    assert result["status"] == "OBSERVED"
    assert result["status"] != "PASS"
    assert result["observation"] == "visual"
    assert result["metadata"] == visual_metadata(turnstile_success_marker=True)
    assert "remote-debugging" not in " ".join(observed["arguments"])  # type: ignore[arg-type]
    assert process.terminated is True
    assert not Path(observed["temporary_root"]).exists()  # type: ignore[arg-type]


def test_bounded_deadline_and_configuration_fail_closed(tmp_path: Path) -> None:
    with pytest.raises(probe.DirectChromeProbeError, match="probe_timeout"):
        probe._remaining(probe.time.monotonic() - 1)
    with pytest.raises(probe.DirectChromeProbeError, match="invalid_configuration"):
        probe.run_probe(chrome_path="chrome", timeout=0)
    with pytest.raises(probe.DirectChromeProbeError, match="invalid_configuration"):
        probe.run_probe(chrome_path="chrome", protocol="unknown")
    with pytest.raises(probe.DirectChromeProbeError, match="invalid_configuration"):
        probe.run_probe(chrome_path="chrome", observation="unknown")


def test_failure_stops_chrome_and_removes_temporary_profile(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    class Process:
        def __init__(self) -> None:
            self.returncode: int | None = None
            self.terminated = False
            self.killed = False
            self.waits: list[float] = []

        def poll(self) -> int | None:
            return self.returncode

        def terminate(self) -> None:
            self.terminated = True

        def kill(self) -> None:
            self.killed = True

        def wait(self, timeout: float) -> int:
            self.waits.append(timeout)
            self.returncode = 0
            return 0

    process = Process()
    observed: dict[str, object] = {}

    def spawn(arguments: list[str]) -> Process:
        observed["arguments"] = arguments
        profile = Path(arguments[1].split("=", 1)[1])
        observed["temporary_root"] = profile.parent
        return process

    monkeypatch.setattr(probe, "_find_chrome", lambda path: "chrome")
    monkeypatch.setattr(probe, "_spawn", spawn)
    monkeypatch.setattr(probe, "_wait_for_devtools", lambda *args: 12345)

    def fail(*args: object) -> None:
        raise probe.DirectChromeProbeError("cdp_unavailable")

    monkeypatch.setattr(probe, "_wait_for_page", fail)
    with pytest.raises(probe.DirectChromeProbeError, match="cdp_unavailable"):
        probe.run_probe(chrome_path="chrome")

    assert process.terminated is True
    assert process.killed is False
    assert process.waits == [probe.CLEANUP_TIMEOUT]
    assert not Path(observed["temporary_root"]).exists()  # type: ignore[arg-type]
    arguments = observed["arguments"]
    assert isinstance(arguments, list)
    assert arguments[-1] == probe.TURNSTILE_URL
    assert not tmp_path.joinpath("chrome").exists()


def test_process_cleanup_kills_only_after_a_bounded_terminate_timeout() -> None:
    class StuckProcess:
        def __init__(self) -> None:
            self.killed = False
            self.waits: list[float] = []

        def poll(self) -> None:
            return None

        def terminate(self) -> None:
            return None

        def kill(self) -> None:
            self.killed = True

        def wait(self, timeout: float) -> int:
            self.waits.append(timeout)
            if not self.killed:
                raise subprocess.TimeoutExpired("chrome", timeout)
            return 0

    process = StuckProcess()
    probe._stop_process(process)  # type: ignore[arg-type]
    assert process.killed is True
    assert process.waits == [probe.CLEANUP_TIMEOUT, probe.CLEANUP_TIMEOUT]


def test_cli_failure_is_nonzero_and_never_echoes_raw_errors(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fail(**kwargs: object) -> None:
        raise RuntimeError(CANARY)

    monkeypatch.setattr(probe, "run_probe", fail)
    assert probe.main(["--execute", "--chrome", "chrome"]) == 1
    captured = capsys.readouterr()
    assert json.loads(captured.out) == {"status": "FAILED", "category": "probe_failed"}
    assert CANARY not in captured.out + captured.err
