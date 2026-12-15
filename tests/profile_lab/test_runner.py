"""Deterministic fake-driver tests for the capture lifecycle."""

from __future__ import annotations

import ast
import asyncio
import hashlib
import json
import sys
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, FormatChecker

from tools.profile_lab.driver import (
    BrowserDriver,
    BrowserObservation,
    CaptureProxy,
    DriverCapabilityError,
    create_playwright_driver,
)
from tools.profile_lab.manifest import CaptureManifest
from tools.profile_lab.models import AcceptanceOracle, Authorization, OracleResult, Target
from tools.profile_lab.runner import CaptureResult, ProfileLabRunner

SECRETS = ("cf-secret", "token-secret", "proxy-secret", "cf_clearance")


class FakeClock:
    def __init__(self) -> None:
        self.now = datetime(2026, 12, 11, 5, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        current = self.now
        self.now += timedelta(milliseconds=125)
        return current


class FakeProxy(CaptureProxy):
    def __init__(self, *, close_error: Exception | None = None) -> None:
        self.closed = False
        self.close_error = close_error

    async def observe_egress(self) -> str | None:
        return "203.0.113.10"

    async def close(self) -> None:
        self.closed = True
        if self.close_error:
            raise self.close_error


class HangingCloseProxy(FakeProxy):
    async def close(self) -> None:
        self.closed = True
        await asyncio.Event().wait()


class FakeDriver(BrowserDriver):
    def __init__(
        self,
        observations: list[BrowserObservation | Exception] | None = None,
        *,
        proxy: FakeProxy | None = None,
        close_error: Exception | None = None,
        hang: bool = False,
    ) -> None:
        self.observations = observations or []
        self.proxy = proxy or FakeProxy()
        self.close_error = close_error
        self.hang = hang
        self.urls: list[str] = []
        self.positive_oracles = 0
        self.negative_oracles = 0
        self.closed = False
        self.started = False
        self.last_observation: BrowserObservation | None = None
        self._accepted_observation_pending = False

    async def start(self) -> None:
        self.started = True

    async def navigate(self, url: str) -> None:
        self.urls.append(url)

    async def observe(self) -> BrowserObservation:
        if self.hang:
            await asyncio.Event().wait()
        if self._accepted_observation_pending and self.last_observation is not None:
            self._accepted_observation_pending = False
            return self.last_observation
        observation = self.observations.pop(0)
        if isinstance(observation, Exception):
            raise observation
        self.last_observation = observation
        return observation

    async def run_acceptance_oracle(self, oracle: AcceptanceOracle) -> bool:
        self.positive_oracles += 1
        accepted = oracle.kind == "cookie"
        if accepted and self.last_observation is not None:
            self.last_observation = replace(
                self.last_observation,
                accepted_http_status=200,
                accepted_body_nonempty=True,
                accepted_url=self.urls[-1],
            )
        self._accepted_observation_pending = True
        return accepted

    async def run_negative_control(self) -> bool:
        self.negative_oracles += 1
        return False

    async def close(self) -> None:
        self.closed = True
        if self.close_error:
            raise self.close_error


def target() -> Target:
    return Target(
        id="target-1",
        url="https://example.test/challenge",
        challenge_type="turnstile",
        authorization=Authorization(
            owner="owner", ticket="ticket-42", expires_at="2027-01-01T00:00:00Z"
        ),
        acceptance_oracle=AcceptanceOracle(kind="cookie", name="cf_clearance"),
        expected_egress="203.0.113.10",
    )


def observation(**overrides) -> BrowserObservation:
    values = dict(
        http_status=200,
        challenge_observed=True,
        challenge_type="turnstile",
        html="<html>cf-secret token-secret</html>",
        cookies={"cf_clearance": "cf-secret"},
        tokens={"challenge": "token-secret"},
        proxy_url="http://proxy-user:proxy-secret@proxy.test:8080",
        artifacts={
            "challenge-summary.json": json.dumps(
                {"status": 200, "html": "<html>cf-secret</html>"}
            ).encode()
        },
    )
    values.update(overrides)
    return BrowserObservation(**values)


def runner_for(driver: FakeDriver, **overrides) -> ProfileLabRunner:
    values = dict(
        driver=driver,
        proxy=driver.proxy,
        clock=FakeClock(),
        id_factory=lambda: "12345678-1234-5678-1234-567812345678",
        secrets=SECRETS,
        max_attempts=3,
        attempt_timeout=0.05,
    )
    values.update(overrides)
    return ProfileLabRunner(**values)


async def test_initial_403_with_final_acceptance_passes_but_type_mismatch_fails() -> None:
    accepted = await runner_for(FakeDriver([observation(http_status=403)])).capture(target())
    assert accepted.oracle_result is OracleResult.PASS
    assert accepted.evidence is not None
    assert accepted.evidence.http_status == 403
    assert accepted.evidence.accepted_http_status == 200

    mismatched = await runner_for(
        FakeDriver([observation(challenge_type="challenge")])
    ).capture(target())
    assert mismatched.oracle_result is OracleResult.FAIL
    assert mismatched.artifact_contents == {}


async def test_success_navigates_collects_egress_and_converts_oracle_evidence() -> None:
    proxy = FakeProxy()
    driver = FakeDriver([observation()], proxy=proxy)

    result = await runner_for(driver).capture(target())

    assert isinstance(result, CaptureResult)
    assert result.oracle_result is OracleResult.PASS
    assert result.evidence is not None
    assert result.evidence.target_id == "target-1"
    assert result.evidence.http_status == 200
    assert result.evidence.challenge_observed is True
    assert result.evidence.cookie_accepted is True
    assert result.evidence.token_accepted is False
    assert result.evidence.negative_control_passed is False
    assert result.evidence.observed_egress == "203.0.113.10"
    assert result.evidence.expected_egress == "203.0.113.10"
    assert driver.urls == ["https://example.test/challenge"]
    assert driver.positive_oracles == 1
    assert driver.negative_oracles == 1
    assert driver.closed and proxy.closed


async def test_successful_retry_clears_prior_attempt_error() -> None:
    driver = FakeDriver([RuntimeError("transient cf-secret"), observation()])

    result = await runner_for(driver, max_attempts=2).capture(target())

    assert result.oracle_result is OracleResult.PASS
    assert result.error is None
    assert result.manifest.result is OracleResult.PASS
    assert result.manifest.error is None
    assert "error" not in result.manifest.to_dict()["capture"]
    assert result.artifact_contents
    assert len(driver.urls) == 2


async def test_native_error_is_bounded_and_closes_driver_and_proxy() -> None:
    proxy = FakeProxy()
    driver = FakeDriver(
        [RuntimeError("native failure cf-secret")] * 3, proxy=proxy
    )

    result = await runner_for(driver).capture(target())

    assert result.oracle_result is OracleResult.FAIL
    assert result.error == "RuntimeError: native failure [REDACTED]"
    assert len(driver.urls) == 3
    assert driver.positive_oracles == 0
    assert driver.closed and proxy.closed


async def test_browser_crash_returns_sanitized_failure_and_closes_resources() -> None:
    proxy = FakeProxy()
    driver = FakeDriver([RuntimeError("browser crashed token-secret")], proxy=proxy)

    result = await runner_for(driver, max_attempts=1).capture(target())

    assert result.oracle_result is OracleResult.FAIL
    assert result.error == "RuntimeError: browser crashed [REDACTED]"
    assert driver.closed and proxy.closed


async def test_timeout_is_bounded_and_resources_close() -> None:
    proxy = FakeProxy()
    driver = FakeDriver(proxy=proxy, hang=True)

    result = await runner_for(driver, max_attempts=2).capture(target())

    assert result.oracle_result is OracleResult.INCONCLUSIVE
    assert result.error == "Capture timed out after 2 attempts"
    assert len(driver.urls) == 2
    assert driver.closed and proxy.closed


async def test_http_200_without_challenge_fails_oracle() -> None:
    driver = FakeDriver([observation(challenge_observed=False)])

    result = await runner_for(driver, max_attempts=1).capture(target())

    assert result.oracle_result is OracleResult.FAIL
    assert result.evidence is not None
    assert result.evidence.challenge_observed is False


async def test_cleanup_failure_is_reported_without_overwriting_capture_result() -> None:
    proxy = FakeProxy(close_error=RuntimeError("proxy close proxy-secret"))
    driver = FakeDriver(
        [observation()], proxy=proxy, close_error=RuntimeError("driver close cf-secret")
    )

    result = await runner_for(driver).capture(target())

    assert result.oracle_result is OracleResult.PASS
    assert result.cleanup_errors == (
        "RuntimeError: driver close [REDACTED]",
        "RuntimeError: proxy close [REDACTED]",
    )
    assert driver.closed and proxy.closed
    assert "cf-secret" not in repr(result)
    assert "proxy-secret" not in repr(result)


async def test_hanging_proxy_cleanup_is_bounded() -> None:
    proxy = HangingCloseProxy()
    driver = FakeDriver([observation()], proxy=proxy)

    result = await asyncio.wait_for(
        runner_for(driver, attempt_timeout=0.01).capture(target()), timeout=0.2
    )

    assert result.cleanup_errors == ("Capture cleanup timed out",)
    assert driver.closed and proxy.closed


async def test_observation_secrets_are_redacted_from_driver_errors() -> None:
    driver = FakeDriver([observation()])

    async def failing_oracle(oracle: AcceptanceOracle) -> bool:
        raw = driver.last_observation
        assert raw is not None
        raise RuntimeError(f"failed {raw.cookies['cf_clearance']} {raw.proxy_url}")

    driver.run_acceptance_oracle = failing_oracle  # type: ignore[method-assign]

    result = await runner_for(driver, secrets=(), max_attempts=1).capture(target())

    assert result.error == "RuntimeError: failed [REDACTED] [REDACTED]"
    serialized = repr(result) + json.dumps(result.manifest.to_dict())
    for secret in ("cf-secret", "proxy-user", "proxy-secret", "proxy.test"):
        assert secret not in serialized


async def test_capture_handles_python_310_asyncio_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Python310TimeoutError(Exception):
        """Model Python 3.10 asyncio.TimeoutError, distinct from builtin."""

    legacy_timeout = Python310TimeoutError()
    assert not isinstance(legacy_timeout, TimeoutError)
    driver = FakeDriver([observation()])
    monkeypatch.setattr(asyncio, "TimeoutError", Python310TimeoutError)

    async def python_310_wait_for(awaitable, timeout):
        awaitable.close()
        raise legacy_timeout

    monkeypatch.setattr(asyncio, "wait_for", python_310_wait_for)

    result = await runner_for(driver, max_attempts=1).capture(target())

    assert result.oracle_result is OracleResult.INCONCLUSIVE
    assert result.error == "Capture timed out after 1 attempts"


async def test_cleanup_handles_python_310_asyncio_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Python310TimeoutError(Exception):
        """Model Python 3.10 asyncio.TimeoutError, distinct from builtin."""

    driver = FakeDriver([observation()])
    real_wait_for = asyncio.wait_for

    async def python_310_wait_for(awaitable, timeout):
        if awaitable.cr_code is FakeDriver.close.__code__:
            awaitable.close()
            raise Python310TimeoutError()
        return await real_wait_for(awaitable, timeout=timeout)

    monkeypatch.setattr(asyncio, "TimeoutError", Python310TimeoutError)
    monkeypatch.setattr(asyncio, "wait_for", python_310_wait_for)

    result = await runner_for(driver).capture(target())

    assert result.cleanup_errors == ("Capture cleanup timed out",)


def test_timeout_handlers_name_asyncio_timeout_error_for_python_310() -> None:
    tree = ast.parse(Path("tools/profile_lab/runner.py").read_text(encoding="utf-8"))

    handlers = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.ExceptHandler)
        and isinstance(node.type, ast.Attribute)
        and isinstance(node.type.value, ast.Name)
        and node.type.value.id == "asyncio"
        and node.type.attr == "TimeoutError"
    ]

    assert len(handlers) == 2, "Capture and cleanup must both catch asyncio.TimeoutError"


def test_runner_timeout_mechanism_supports_python_310() -> None:
    source_path = Path("tools/profile_lab/runner.py")
    tree = ast.parse(source_path.read_text(encoding="utf-8"))

    timeout_calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "asyncio"
        and node.func.attr == "timeout"
    ]

    assert not timeout_calls, "asyncio.timeout requires Python 3.11; use asyncio.wait_for"


async def test_artifact_sha256_is_actual_content_digest() -> None:
    content = b'{"status": 200, "html": "<html>cf-secret</html>"}'
    driver = FakeDriver([observation(artifacts={"summary.json": content})])

    result = await runner_for(driver).capture(target())

    artifact = result.manifest.to_dict()["capture"]["artifacts"][0]
    assert artifact["name"] == "summary.json"
    assert artifact["path"] == "artifacts/summary.json"
    assert artifact["sha256"] == hashlib.sha256(content).hexdigest()


async def test_manifest_and_result_repr_never_contain_raw_observation_secrets() -> None:
    driver = FakeDriver([observation()])

    result = await runner_for(driver).capture(target())

    serialized = repr(result) + repr(result.manifest) + json.dumps(result.manifest.to_dict())
    for secret in (*SECRETS, "proxy-user", "<html>", "raw_html"):
        assert secret not in serialized


async def test_capture_id_and_timestamp_are_injected() -> None:
    driver = FakeDriver([observation()])

    result = await runner_for(driver).capture(target())

    data = result.manifest.to_dict()
    assert data["capture_id"] == "12345678-1234-5678-1234-567812345678"
    assert data["timestamp"] == "2026-12-11T05:00:00+00:00"
    assert data["capture"]["duration_ms"] == 125


async def test_generated_manifest_validates_against_real_json_schema() -> None:
    driver = FakeDriver([observation()])

    result = await runner_for(driver).capture(target())

    schema = json.loads(
        Path("tools/profile-lab/manifest_schema.json").read_text(encoding="utf-8")
    )
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    validator.validate(result.manifest.to_dict())


def test_playwright_factory_is_lazy_and_has_clear_capability_error() -> None:
    original = sys.modules.get("playwright")
    sys.modules["playwright"] = None
    try:
        with pytest.raises(DriverCapabilityError, match="optional Playwright"):
            create_playwright_driver()
    finally:
        if original is None:
            sys.modules.pop("playwright", None)
        else:
            sys.modules["playwright"] = original


def test_driver_module_has_no_eager_playwright_import() -> None:
    assert "playwright" not in sys.modules
