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


def test_complete_probe_session_requires_completion_and_probe_records(tmp_path: Path) -> None:
    session = tmp_path / "sessions" / "session-0000"
    session.mkdir(parents=True)
    (session / "session.json").write_text(json.dumps({"complete": False}), encoding="utf-8")
    (session / "capture.json").write_text(json.dumps({"payloads": []}), encoding="utf-8")
    assert not normal_chrome.has_complete_probe_session(tmp_path)
    (session / "session.json").write_text(json.dumps({"complete": True}), encoding="utf-8")
    (session / "capture.json").write_text(json.dumps({"payloads": [{"payload": {"1": {}}}]}), encoding="utf-8")
    assert normal_chrome.has_complete_probe_session(tmp_path)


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
    monkeypatch.setattr(normal_chrome, "_spawn", lambda arguments: Process())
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
