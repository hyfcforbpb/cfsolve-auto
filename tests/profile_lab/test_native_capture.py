"""Offline contracts for the optional native ProfileLab capability."""

from __future__ import annotations

import asyncio
import hashlib
import json
import sys
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from jsonschema import Draft202012Validator, FormatChecker

from cfsolve_auto.bundle import ProfileBundleManifest, sign_bundle, verify_bundle
from tools.profile_lab.driver import BrowserObservation
from tools.profile_lab.models import OracleResult
from tools.profile_lab.native_capture import (
    NativeCapture,
    NativeCaptureResult,
    NativeCapabilityStatus,
    create_native_capture_proxy,
    generate_profile,
)
from tools.profile_lab.runner import ProfileLabRunner

from test_runner import FakeDriver, FakeProxy, target


def test_missing_native_extension_returns_typed_unavailable_result(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Removing the native extension must not create a profile or raise ImportError."""
    monkeypatch.setitem(sys.modules, "cfsolve_auto_native", None)

    capability = NativeCapture().generate_profile(tmp_path)

    assert capability.status is NativeCapabilityStatus.UNAVAILABLE
    assert capability.profile is None
    assert capability.answers is None
    assert capability.reason
    assert list(tmp_path.iterdir()) == []


def test_native_import_is_lazy() -> None:
    """Importing maintenance models must not load the native extension."""
    assert "cfsolve_auto_native" not in sys.modules


def test_unrun_capture_has_not_run_status_and_no_artifacts() -> None:
    """An adapter that was never started must not imply a capture succeeded."""
    capability = NativeCapture().capture_result()

    assert capability.status is NativeCapabilityStatus.NOT_RUN
    assert capability.manifest is None
    assert capability.artifacts == {}


def test_native_proxy_adapter_starts_before_driver_and_stops_after_capture(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The native async proxy must satisfy the runner protocol without a fake PASS."""
    operations: list[str] = []

    class NativeProxy:
        address = "127.0.0.1:8080"
        ca_pem = "private-ca"

        @classmethod
        async def start(cls, out_dir: str, **options: object) -> "NativeProxy":
            operations.append("start")
            assert options["sites"] == ["example.test"]
            assert options["base_profile"] == "chrome-149-linux"
            return cls()

        async def stop(self) -> None:
            operations.append("stop")

    monkeypatch.setattr(NativeCapture, "_native", lambda: type("Native", (), {"CaptureProxy": NativeProxy}))
    driver = FakeDriver(
        [BrowserObservation(
            http_status=200,
            challenge_observed=True,
            challenge_type="turnstile",
            artifacts={"capture-summary.json": b'{"status": 200}'},
        )],
        proxy=FakeProxy(),
    )
    options: list[dict[str, object]] = []

    def factory(**kwargs: object) -> FakeDriver:
        options.append(kwargs)
        return driver

    result = NativeCapture.capture_live(
        target(),
        driver_factory=factory,
        proxy=create_native_capture_proxy(
            target(), base_profile="chrome_capture_160"
        ),
    )

    assert result.status is NativeCapabilityStatus.FAILED
    assert result.artifacts == {}
    assert operations == ["start", "stop"]
    assert options == [{
        "proxy_url": "http://127.0.0.1:8080",
        "ignore_https_errors": True,
    }]
    assert driver.closed


def test_live_capture_closes_native_proxy_when_driver_construction_fails() -> None:
    """A failed optional Playwright import must not leak a running native proxy."""
    class NativeProxy:
        address = "127.0.0.1:8080"
        stopped = False

        @classmethod
        async def start(cls, out_dir: str, **options: object) -> "NativeProxy":
            return cls()

        async def stop(self) -> None:
            self.stopped = True

    proxy = create_native_capture_proxy(
        target(), base_profile="chrome_capture_160"
    )
    proxy._native = NativeProxy()

    def unavailable(**options: object) -> None:
        raise RuntimeError("cf_clearance")

    result = NativeCapture.capture_live(target(), driver_factory=unavailable, proxy=proxy)

    assert result.status is NativeCapabilityStatus.FAILED
    assert proxy._native.stopped


def test_live_capture_without_recording_proxy_fails_before_browser_start() -> None:
    """A real driver without a recording proxy must not become an unrecorded capture."""
    class DriverWithoutProxy:
        started = False

        async def start(self) -> None:
            self.started = True

    driver = DriverWithoutProxy()
    result = NativeCapture.capture_live(target(), driver_factory=lambda **options: driver)

    assert result.status is NativeCapabilityStatus.FAILED
    assert result.manifest is None
    assert result.artifacts == {}
    assert not driver.started


def test_live_capture_default_constructs_lazy_playwright_driver(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Omitting the test factory must use create_playwright_driver exactly once."""
    driver = FakeDriver(
        [BrowserObservation(
            http_status=200,
            challenge_observed=True,
            challenge_type="turnstile",
            artifacts={"capture-summary.json": b'{"status": 200}'},
        )],
        proxy=FakeProxy(),
    )
    calls: list[dict[str, object]] = []

    def factory(**options: object) -> FakeDriver:
        calls.append(options)
        return driver

    monkeypatch.setattr("tools.profile_lab.native_capture.create_playwright_driver", factory)
    result = NativeCapture.capture_live(target())

    assert result.status is NativeCapabilityStatus.CAPTURED
    assert calls == [{}]
    assert driver.started and driver.closed and driver.proxy.closed


def test_live_capture_uses_playwright_factory_and_real_runner(tmp_path: Path) -> None:
    """The live adapter must construct its injected driver and pass the selected profile."""
    driver = FakeDriver(
        [BrowserObservation(
            http_status=200,
            challenge_observed=True,
            challenge_type="turnstile",
            artifacts={"capture-summary.json": b'{"status": 200}'},
        )],
        proxy=FakeProxy(),
    )
    factory_options: list[dict[str, object]] = []

    def factory(**options: object) -> FakeDriver:
        factory_options.append(options)
        return driver

    result = NativeCapture.capture_live(
        target(),
        driver_factory=factory,
        base_profile="chrome_capture_160",
    )

    assert result.status is NativeCapabilityStatus.CAPTURED
    assert factory_options == [{}]
    assert driver.started and driver.closed and driver.proxy.closed
    assert result.manifest is not None
    assert result.manifest.manifest.base_profile == "chrome_capture_160"
    assert result.artifacts == {"capture-summary.json": b'{"status": 200}'}


def test_native_proxy_does_not_treat_expected_egress_as_observed() -> None:
    """An unobservable native egress must make the evidence oracle INCONCLUSIVE."""
    proxy = create_native_capture_proxy(
        target(), base_profile="chrome_capture_160"
    )

    assert asyncio.run(proxy.observe_egress()) is None


def test_native_proxy_generates_candidate_profile_without_raw_capture_artifacts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A passing capture emits generated candidates, never the raw POST session."""
    operations: list[str] = []

    class NativeProxy:
        address = "127.0.0.1:8080"

        @classmethod
        async def start(cls, out_dir: str, **options: object) -> "NativeProxy":
            operations.append("start")
            assert options["base_profile"] == "chrome-149-linux"
            return cls()

        async def stop(self) -> None:
            operations.append("stop")

    def generate(capture_dir: str, output_path: object, base_profile: object, rejected: object) -> tuple[str, str]:
        assert base_profile == "chrome-149-linux"
        return (
            json.dumps({"engine": "chromium", "answers": "old/answers.json"}),
            json.dumps({"reference": "f60d35ea941bf6cb", "probes": {"1": {}}}),
        )

    native = type("Native", (), {"CaptureProxy": NativeProxy, "generate_profile": staticmethod(generate)})
    monkeypatch.setattr(NativeCapture, "_native", lambda: native)
    proxy = create_native_capture_proxy(target(), base_profile="chrome_capture_160")
    monkeypatch.setattr(proxy, "observe_egress", lambda: asyncio.sleep(0, result="203.0.113.10"))
    driver = FakeDriver(
        [BrowserObservation(
            http_status=200,
            challenge_observed=True,
            challenge_type="turnstile",
            artifacts={"capture-summary.json": b'{"status": 200}'},
        )],
        proxy=FakeProxy(),
    )

    result = NativeCapture.capture_live(target(), driver_factory=lambda **options: driver, proxy=proxy)

    assert result.status is NativeCapabilityStatus.CAPTURED
    assert operations == ["start", "stop"]
    assert set(result.artifacts) == {"capture-summary.json", "profile.json", "answers.json"}
    profile = json.loads(result.artifacts["profile.json"])
    assert profile["answers"] == "answers.json"
    assert "challenge_page_answers" not in profile
    assert json.loads(result.artifacts["answers.json"])["reference"] == "f60d35ea941bf6cb"
    assert proxy.capture_directory is None
    expected = {item.name: item.sha256 for item in result.manifest.manifest.artifacts}
    assert set(expected) == set(result.artifacts)
    assert all(hashlib.sha256(result.artifacts[name]).hexdigest() == digest for name, digest in expected.items())


def test_native_proxy_egress_probe_uses_configured_route(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The observed IP comes from an actual probe response, not the expected value."""
    configured = replace(
        target(),
        upstream_proxy="http://proxy.test:8080",
        egress_observation_url="https://egress.test/ip",
    )
    proxy = create_native_capture_proxy(configured, base_profile="chrome_capture_160")
    proxy._native = type("Native", (), {"address": "127.0.0.1:8080", "ca_pem": "ca"})()
    monkeypatch.setattr("tools.profile_lab.native_capture.ssl.create_default_context", lambda cadata: object())
    calls: list[tuple[str, dict[str, object]]] = []

    class Response:
        def __enter__(self) -> "Response":
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def read(self, limit: int) -> bytes:
            assert limit == 128
            return b"203.0.113.10\n"

    class Opener:
        def open(self, request: object, timeout: int) -> Response:
            calls.append((request.full_url, {"timeout": timeout}))
            return Response()

    monkeypatch.setattr("tools.profile_lab.native_capture.urllib.request.build_opener", lambda *handlers: Opener())
    assert asyncio.run(proxy.observe_egress()) == "203.0.113.10"
    assert calls == [("https://egress.test/ip", {"timeout": 10})]


@pytest.mark.parametrize(
    ("observed_egress", "expected_result"),
    [("203.0.113.10", "PASS"), ("198.51.100.20", "FAIL")],
)
def test_native_acceptance_uses_candidate_and_fresh_control(
    monkeypatch: pytest.MonkeyPatch, observed_egress: str, expected_result: str
) -> None:
    """Native evidence requires candidate acceptance and a rejected fresh control."""
    constructions: list[tuple[dict[str, object], object, object]] = []
    probes: list[str] = []

    class Cookie:
        name = "cf_clearance"
        domain = "example.test"
        path = "/"

    class Clearance:
        cookies = [Cookie()]

    class Response:
        status = 200
        url = "https://example.test/challenge"

        def text(self) -> str:
            return "ordinary page"

    class Outcome:
        def __init__(self, cleared: bool) -> None:
            self.is_cleared = cleared
            self.clearance = Clearance()

    class Options:
        def __init__(self, proxy: object) -> None:
            self.proxy = proxy

    class Browser:
        @classmethod
        def from_json(cls, profile: dict[str, object], answers: object, challenge_answers: object) -> "Browser":
            constructions.append((profile, answers, challenge_answers))
            return cls(challenge_answers is not None)

        def __init__(self, accepted: bool) -> None:
            self.accepted = accepted

        async def solve(self, url: str, *, options: object) -> Outcome:
            assert options.proxy is None
            return Outcome(self.accepted)

        async def get_cleared(self, url: str, clearance: object) -> Response:
            return Response()

        async def probe_egress(self, url: str, clearance: object) -> str:
            probes.append(url)
            return observed_egress

    monkeypatch.setattr(NativeCapture, "_native", lambda: type("Native", (), {"Browser": Browser, "Options": Options}))
    evidence = NativeCapture.validate_acceptance(
        replace(
            target(),
            challenge_type="challenge",
            egress_observation_url="https://egress.test/ip",
        ),
        profile={"engine": "chromium"},
        answers={"reference": "current"},
        capture_id="capture-1",
        profile_sha256="a" * 64,
        answers_sha256="b" * 64,
        manifest_sha256="c" * 64,
    )

    assert evidence == {
        "target_id": "target-1",
        "capture_id": "capture-1",
        "profile_sha256": "a" * 64,
        "answers_sha256": "b" * 64,
        "manifest_sha256": "c" * 64,
        "native_acceptance": expected_result,
        "negative_control": "PASS",
        "protocol_matrix": {"challenge_page": expected_result},
    }
    assert len(constructions) == 2
    assert constructions[0][1:] == (None, {"reference": "current"})
    assert constructions[1][1:] == (None, None)
    assert probes == ["https://egress.test/ip"]


def test_native_acceptance_rejects_wrong_cookie_and_turnstile_without_receiver(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A generic cleared result or token is not the configured acceptance proof."""
    class Clearance:
        cookies = []

    class Browser:
        @classmethod
        def from_json(cls, *args: object) -> "Browser":
            return cls()

        async def solve(self, url: str, *, options: object) -> object:
            return type("Outcome", (), {"is_cleared": True, "clearance": Clearance()})()

        async def get_cleared(self, url: str, clearance: object) -> object:
            return type("Response", (), {"status": 200, "url": url, "text": lambda self: "ordinary"})()

        async def probe_egress(self, url: str, clearance: object) -> str:
            return "203.0.113.10"

    native = type("Native", (), {"Browser": Browser, "Options": lambda proxy: object()})
    monkeypatch.setattr(NativeCapture, "_native", lambda: native)
    common = {
        "profile": {"engine": "chromium"},
        "answers": {},
        "capture_id": "capture-1",
        "profile_sha256": "a" * 64,
        "answers_sha256": "b" * 64,
        "manifest_sha256": "c" * 64,
    }
    wrong_cookie = NativeCapture.validate_acceptance(
        replace(
            target(),
            challenge_type="challenge",
            egress_observation_url="https://egress.test/ip",
        ),
        **common,
    )
    assert wrong_cookie["native_acceptance"] == "FAIL"
    turnstile = NativeCapture.validate_acceptance(target(), **common)
    assert turnstile["native_acceptance"] == "INCONCLUSIVE"
    assert turnstile["protocol_matrix"] == {"turnstile": "INCONCLUSIVE"}


@pytest.mark.parametrize(
    ("status", "body"),
    [(302, "ordinary"), (200, ""), (200, "   \n")],
)
def test_native_acceptance_rejects_redirect_and_empty_final_page(
    monkeypatch: pytest.MonkeyPatch, status: int, body: str
) -> None:
    class Cookie:
        name = "cf_clearance"
        domain = "example.test"
        path = "/"

    class Clearance:
        cookies = [Cookie()]

    class Browser:
        @classmethod
        def from_json(cls, *args: object) -> "Browser":
            return cls()

        async def solve(self, url: str, *, options: object) -> object:
            return type("Outcome", (), {"is_cleared": True, "clearance": Clearance()})()

        async def probe_egress(self, url: str, clearance: object) -> str:
            return "203.0.113.10"

        async def get_cleared(self, url: str, clearance: object) -> object:
            return type(
                "Response",
                (),
                {"status": status, "url": url, "text": lambda self: body},
            )()

    native = type("Native", (), {"Browser": Browser, "Options": lambda proxy: object()})
    monkeypatch.setattr(NativeCapture, "_native", lambda: native)
    evidence = NativeCapture.validate_acceptance(
        replace(
            target(),
            challenge_type="challenge",
            egress_observation_url="https://egress.test/ip",
        ),
        profile={"engine": "chromium"},
        answers={},
        capture_id="capture-1",
        profile_sha256="a" * 64,
        answers_sha256="b" * 64,
        manifest_sha256="c" * 64,
    )
    assert evidence["native_acceptance"] == "FAIL"


def test_live_capture_factory_failure_is_typed_and_does_not_write(tmp_path: Path) -> None:
    """A factory exception must not escape with secrets or leave candidate output."""
    def factory(**options: object) -> None:
        raise RuntimeError("cf_clearance cf-secret")

    result = NativeCapture.capture_live(target(), driver_factory=factory)

    assert result.status is NativeCapabilityStatus.FAILED
    assert result.manifest is None
    assert result.artifacts == {}
    assert "cf_clearance" not in result.reason
    assert "cf-secret" not in result.reason
    with pytest.raises(ValueError, match="No validated"):
        NativeCapture.write_artifacts(result, tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_fake_native_capture_emits_only_validated_artifacts(tmp_path: Path) -> None:
    """Dropping manifest validation must reject fake capture output."""
    observation = BrowserObservation(
        http_status=200,
        challenge_observed=True,
        challenge_type="turnstile",
        artifacts={"profile.json": b'{"fingerprint": {"user_agent": "validated"}}'},
    )
    driver = FakeDriver([observation], proxy=FakeProxy())
    capture = NativeCapture(
        runner=ProfileLabRunner(
            driver,
            driver.proxy,
            clock=lambda: datetime(2026, 12, 11, tzinfo=timezone.utc),
            id_factory=lambda: "12345678-1234-5678-1234-567812345678",
        )
    )

    result = capture.capture_result(target())
    written = capture.write_artifacts(result, tmp_path)

    assert result.status is NativeCapabilityStatus.CAPTURED
    assert result.manifest is not None
    assert result.manifest.oracle_result is OracleResult.PASS
    schema = json.loads(Path("tools/profile-lab/manifest_schema.json").read_text())
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(
        result.manifest.manifest.to_dict()
    )
    assert set(written) == {"capture-manifest.json", "profile.json"}
    assert json.loads((tmp_path / "capture-manifest.json").read_text())["capture"]["success"]
    assert (tmp_path / "profile.json").read_bytes() == observation.artifacts["profile.json"]


def test_invalid_artifact_name_returns_typed_failure(tmp_path: Path) -> None:
    """An unsafe fake artifact must produce FAILED, not an uncaught exception."""
    observation = BrowserObservation(
        http_status=200,
        challenge_observed=True,
        challenge_type="turnstile",
        artifacts={"../secret.json": b"not an artifact"},
    )
    driver = FakeDriver([observation], proxy=FakeProxy())
    capture = NativeCapture(runner=ProfileLabRunner(driver, driver.proxy, max_attempts=1))

    result = capture.capture_result(target())

    assert result.status is NativeCapabilityStatus.FAILED
    assert result.artifacts == {}
    assert result.manifest is None
    assert list(tmp_path.iterdir()) == []


def test_artifact_bytes_must_match_validated_manifest_digest(tmp_path: Path) -> None:
    """Changing bytes after manifest validation must prevent artifact export."""
    observation = BrowserObservation(
        http_status=200,
        challenge_observed=True,
        challenge_type="turnstile",
        artifacts={"profile.json": b'{"validated": true}'},
    )
    driver = FakeDriver([observation], proxy=FakeProxy())
    capture = NativeCapture(
        runner=ProfileLabRunner(
            driver,
            driver.proxy,
            id_factory=lambda: "12345678-1234-5678-1234-567812345678",
        )
    )
    result = capture.capture_result(target())
    tampered = NativeCaptureResult(
        result.status,
        result.reason,
        result.manifest,
        {"profile.json": b'{"validated": false}'},
    )

    with pytest.raises(ValueError, match="digest"):
        capture.write_artifacts(tampered, tmp_path)


def test_validated_profile_can_use_existing_bundle_signing() -> None:
    """Sanitized profile output must compose with, not replace, bundle signing."""
    profile = {"fingerprint": {"user_agent": "validated"}, "answers": {}}
    manifest = ProfileBundleManifest(
        name="offline-fake",
        profile=profile,
        schema_version=1,
        browser_identity={"name": "chrome", "version": "149", "platform": "linux"},
        min_core_version="1.0.0",
        max_core_version="2.0.0",
        created_at="2026-12-11T00:00:00Z",
    )
    key = Ed25519PrivateKey.generate()

    signature = sign_bundle(manifest, key)

    assert verify_bundle(manifest, signature, key.public_key())


def test_generate_profile_errors_never_expose_native_sensitive_text(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def fail(*args: object) -> object:
        raise RuntimeError("cookie-secret https://user:password@example.test/?token=secret")

    monkeypatch.setattr(
        NativeCapture,
        "_native",
        lambda: type("Native", (), {"generate_profile": staticmethod(fail)}),
    )
    result = NativeCapture.generate_profile(tmp_path, base_profile="chrome_capture_160")
    serialized = result.reason + repr(result)
    assert result.status is NativeCapabilityStatus.FAILED
    for sensitive in ("cookie-secret", "proxy-user", "password", "token=secret", "example.test"):
        assert sensitive not in serialized


def test_generate_profile_convenience_adapter_returns_capability(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The public generate_profile adapter must preserve typed UNAVAILABLE output."""
    monkeypatch.setitem(sys.modules, "cfsolve_auto_native", None)

    result = generate_profile(tmp_path)

    assert result.status is NativeCapabilityStatus.UNAVAILABLE
    assert result.profile is None
