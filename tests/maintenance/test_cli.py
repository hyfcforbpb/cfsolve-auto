"""Tests for the deterministic maintenance CLI."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
FIXTURES = REPO_ROOT / "tests" / "fixtures" / "incidents"

SECRET_MARKERS = [
    "cookie",
    "Cookie",
    "set-cookie",
    "token=",
    "proxy_secret",
    "proxy-secret",
    "authorization",
    "Authorization",
    "raw_payload",
    "cf_clearance=",
]


def _run_cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "cfsolve_auto.maintenance", *args],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
        env={
            "PATH": "",
            "PYTHONPATH": str(REPO_ROOT / "python"),
            "SYSTEMROOT": r"C:\Windows",
        },
    )


class TestReproduce:
    def test_reproduce_profile_stale_fixture(self) -> None:
        result = _run_cli("reproduce", "--fixture", str(FIXTURES / "profile_stale.json"))
        assert result.returncode == 0, result.stderr
        payload = json.loads(result.stdout)
        assert payload["incident"]["target_host"]
        assert payload["incident"]["id"]

    def test_reproduce_is_deterministic(self) -> None:
        a = _run_cli("reproduce", "--fixture", str(FIXTURES / "profile_stale.json"))
        b = _run_cli("reproduce", "--fixture", str(FIXTURES / "profile_stale.json"))
        assert a.stdout == b.stdout

    def test_reproduce_does_not_leak_secrets(self) -> None:
        result = _run_cli("reproduce", "--fixture", str(FIXTURES / "profile_stale.json"))
        for marker in SECRET_MARKERS:
            assert marker not in result.stdout, marker


class TestClassify:
    def test_classify_profile_stale(self) -> None:
        result = _run_cli("classify", "--fixture", str(FIXTURES / "profile_stale.json"))
        assert result.returncode == 0, result.stderr
        payload = json.loads(result.stdout)
        assert payload["classification"] == "PROFILE"
        assert len(payload["candidates"]) == 1
        assert payload["candidates"][0]["kind"] == "PROFILE"

    def test_classify_ambiguous(self) -> None:
        result = _run_cli("classify", "--fixture", str(FIXTURES / "ambiguous.json"))
        assert result.returncode == 0, result.stderr
        payload = json.loads(result.stdout)
        assert payload["classification"] == "AMBIGUOUS"
        assert payload["candidates"] == []

    def test_classify_does_not_leak_secrets(self) -> None:
        for fixture in ("profile_stale.json", "ambiguous.json"):
            result = _run_cli("classify", "--fixture", str(FIXTURES / fixture))
            for marker in SECRET_MARKERS:
                assert marker not in result.stdout, (fixture, marker)


class TestExport:
    def test_export_empty_store(self, tmp_path: Path) -> None:
        store_path = tmp_path / "store.json"
        result = _run_cli("export", "--store", str(store_path))
        assert result.returncode == 0, result.stderr
        payload = json.loads(result.stdout)
        assert payload["incidents"] == []

    def test_export_after_ingest(self, tmp_path: Path) -> None:
        store_path = tmp_path / "store.json"
        ingest = _run_cli(
            "reproduce",
            "--fixture", str(FIXTURES / "profile_stale.json"),
            "--store", str(store_path),
        )
        assert ingest.returncode == 0, ingest.stderr
        result = _run_cli("export", "--store", str(store_path))
        assert result.returncode == 0, result.stderr
        payload = json.loads(result.stdout)
        assert len(payload["incidents"]) == 1

    def test_export_does_not_leak_secrets(self, tmp_path: Path) -> None:
        store_path = tmp_path / "store.json"
        _run_cli(
            "reproduce",
            "--fixture", str(FIXTURES / "profile_stale.json"),
            "--store", str(store_path),
        )
        result = _run_cli("export", "--store", str(store_path))
        for marker in SECRET_MARKERS:
            assert marker not in result.stdout, marker


class TestFixtureValidation:
    @pytest.mark.parametrize("command", ["reproduce", "classify"])
    def test_url_fixture_fails_without_disclosing_input(self, command: str) -> None:
        """A local-file CLI must reject URLs without reflecting secret URL data."""
        secret_url = "https://example.com/private.json?token=do-not-leak"
        result = _run_cli(command, "--fixture", secret_url)

        assert result.returncode == 2
        assert result.stdout == ""
        assert "existing local JSON file" in result.stderr
        assert "Traceback" not in result.stderr
        assert secret_url not in result.stderr
        assert "do-not-leak" not in result.stderr


class TestNoBrowserOrLiveClaim:
    def test_cli_module_does_not_import_browser(self) -> None:
        """The maintenance CLI must not import any browser machinery."""
        cli_path = REPO_ROOT / "python" / "cfsolve_auto" / "maintenance" / "cli.py"
        source = cli_path.read_text(encoding="utf-8")
        for forbidden in ("playwright", "selenium", "webdriver", "browser"):
            assert forbidden not in source.lower(), forbidden
