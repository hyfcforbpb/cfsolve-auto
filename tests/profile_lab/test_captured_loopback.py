"""Process-level checks for the native, loopback-only Channel::submit proof.

Build ``examples/captured_loopback.rs`` into a fresh E: target first, then set
``CARGO_TARGET_DIR`` (or ``CFSOLVE_LOOPBACK_TARGET``) to that same directory.
The test never contacts an external target and never builds into the shared
CRT-incompatible target directories.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess

import pytest


SCENARIOS = {
    "wrong-wire": "wrong-wire",
    "wrong-length": "wrong-length",
    "wrong-body": "wrong-body",
    "bad-decode": "response-decode",
    "timeout": "timeout",
}
REPORT_KEYS = {
    "schema",
    "scenario",
    "outcome",
    "native_call",
    "posts",
    "method",
    "content_type",
    "content_length",
    "body_matches",
    "bounded_response_decode",
    "program_bytes",
    "failure",
}
FORBIDDEN_OUTPUT = (
    "cf-chl",
    "cookie",
    "set-cookie",
    "loopback-ray",
    "loopback-chl",
    "synthetic-payload",
    "notb64",
)


def executable() -> Path:
    target = os.environ.get("CFSOLVE_LOOPBACK_TARGET") or os.environ.get(
        "CARGO_TARGET_DIR"
    )
    if not target:
        pytest.skip("set CARGO_TARGET_DIR to a fresh E: target for native loopback tests")
    target_path = Path(target)
    if os.name == "nt" and target_path.drive.lower() != "e:":
        pytest.fail(f"loopback builds require a fresh E: target, got {target}")
    suffix = ".exe" if os.name == "nt" else ""
    binary = target_path / "debug" / "examples" / f"captured_loopback{suffix}"
    if not binary.is_file():
        pytest.skip(f"native loopback example is not built at {binary}")
    return binary


def run_scenario(scenario: str) -> dict[str, object]:
    try:
        completed = subprocess.run(
            [str(executable()), "--scenario", scenario],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        pytest.fail(f"{scenario} exceeded the process timeout: {error}")
    combined = (completed.stdout + completed.stderr).lower()
    for forbidden in FORBIDDEN_OUTPUT:
        assert forbidden not in combined
    assert completed.returncode == 0, completed.stdout or completed.stderr
    assert completed.stderr == ""
    lines = completed.stdout.splitlines()
    assert len(lines) == 1
    report = json.loads(lines[0])
    assert set(report) == REPORT_KEYS
    assert report["schema"] == "captured-loopback-proof-v1"
    assert report["scenario"] == scenario
    assert report["outcome"] == "pass"
    assert report["native_call"] == "Channel::submit"
    assert report["posts"] == 1
    return report


def test_missing_native_target_skips_executable_checks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The hermetic suite skips opt-in native runs but still checks that behavior."""
    monkeypatch.delenv("CFSOLVE_LOOPBACK_TARGET", raising=False)
    monkeypatch.delenv("CARGO_TARGET_DIR", raising=False)
    with pytest.raises(pytest.skip.Exception, match="fresh E: target"):
        executable()


def test_native_channel_submit_posts_one_exact_raw_body_and_decodes_response() -> None:
    """A transport mutation must break exact wire, length, body, or decode evidence."""
    report = run_scenario("success")
    assert report["method"] == "POST"
    assert report["content_type"] == "application/octet-stream"
    assert isinstance(report["content_length"], int)
    assert report["content_length"] > 0
    assert report["body_matches"] is True
    assert report["bounded_response_decode"] is True
    assert report["program_bytes"] == 4
    assert report["failure"] is None


@pytest.mark.parametrize(("scenario", "failure"), SCENARIOS.items())
def test_native_loopback_negative_controls(
    scenario: str, failure: str
) -> None:
    """Accepting the named malformed exchange must make its scenario fail."""
    report = run_scenario(scenario)
    assert report["failure"] == failure
    assert report["bounded_response_decode"] is False
    assert report["program_bytes"] is None
