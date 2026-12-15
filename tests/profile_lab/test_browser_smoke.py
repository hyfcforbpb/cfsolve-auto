"""Offline contracts for the real-browser maintenance smoke command."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from tools.profile_lab.driver import BrowserObservation
from tools.profile_lab.smoke import main

ROOT = Path(__file__).resolve().parents[2]
URL = "https://example.com/"
SECRET = "raw-browser-secret"


class FakeDriver:
    def __init__(self, *, failure: str | None = None) -> None:
        self.failure = failure
        self.operations: list[str] = []
        self.options: dict[str, Any] = {}

    async def start(self) -> None:
        self.operations.append("start")
        if self.failure == "start":
            raise RuntimeError(SECRET)

    async def navigate(self, url: str) -> None:
        self.operations.append("navigate")
        if self.failure == "navigate":
            raise RuntimeError(SECRET)

    async def observe(self) -> BrowserObservation:
        self.operations.append("observe")
        if self.failure == "observe":
            raise RuntimeError(SECRET)
        return BrowserObservation(
            http_status=200,
            challenge_observed=False,
            challenge_type=None,
            html=SECRET,
            cookies={"session": SECRET},
            tokens={"token": SECRET},
            proxy_url=SECRET,
        )

    async def close(self) -> None:
        self.operations.append("close")
        if self.failure == "close":
            raise RuntimeError(SECRET)


def run_main(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    driver: FakeDriver,
    argv: list[str] | None = None,
) -> tuple[int, str, str]:
    def factory(**options: Any) -> FakeDriver:
        driver.options = options
        return driver

    monkeypatch.setattr("tools.profile_lab.smoke.create_playwright_driver", factory)
    code = main(argv or ["--url", URL, "--executable-path", "C:/Edge/msedge.exe"])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_smoke_runs_only_plumbing_and_emits_allowlisted_json(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Raw observation fields or an acceptance call must not enter smoke output."""
    driver = FakeDriver()

    code, stdout, stderr = run_main(monkeypatch, capsys, driver)

    assert code == 0
    assert json.loads(stdout) == {
        "status": "PASS",
        "http_status": 200,
        "challenge_observed": False,
        "challenge_type": None,
        "cookie_count": 1,
        "token_count": 1,
    }
    assert stderr == ""
    assert driver.operations == ["start", "navigate", "observe", "close"]
    assert driver.options == {"executable_path": "C:/Edge/msedge.exe"}
    assert SECRET not in stdout


@pytest.mark.parametrize("failure", ["start", "navigate", "observe", "close"])
def test_smoke_closes_driver_and_sanitizes_every_failure(
    failure: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A missing finally or raw exception propagation must fail this contract."""
    driver = FakeDriver(failure=failure)

    code, stdout, stderr = run_main(monkeypatch, capsys, driver)

    assert code == 1
    assert json.loads(stdout) == {
        "status": "FAIL",
        "error": "Browser smoke failed; browser details are redacted",
    }
    assert stderr == ""
    assert driver.operations[-1] == "close"
    assert SECRET not in stdout


def test_smoke_requires_https_before_creating_driver(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A non-HTTPS URL must be rejected without launching a browser."""
    def unexpected_factory(**options: Any) -> FakeDriver:
        raise AssertionError("driver must not be created")

    monkeypatch.setattr("tools.profile_lab.smoke.create_playwright_driver", unexpected_factory)

    assert main(["--url", "http://example.com/"]) == 2
    captured = capsys.readouterr()
    assert json.loads(captured.out) == {
        "status": "FAIL",
        "error": "Smoke URL must use HTTPS",
    }
    assert captured.err == ""


def test_smoke_module_entrypoint_uses_tools_package() -> None:
    """The documented module command must resolve from the maintenance directory."""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT)
    completed = subprocess.run(
        [sys.executable, "-m", "profile_lab.smoke", "--url", "http://example.com/"],
        cwd=ROOT / "tools",
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert completed.returncode == 2
    assert json.loads(completed.stdout)["status"] == "FAIL"
    assert completed.stderr == ""
