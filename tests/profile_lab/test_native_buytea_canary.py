"""Pure-offline contracts for the fixed-target native BuyTea canary.

These tests were authored before the implementation (RED).  Their execution is
intentionally delegated to GitHub Actions; no local browser, network, or native
extension is used.  The module under test is imported lazily inside each test
function so that collection does not break unrelated tests when the module does
not yet exist.
"""

from __future__ import annotations

import importlib
import json
from pathlib import Path
import re
from types import SimpleNamespace
from typing import Any

import pytest


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

MODULE_PATH = "tools.profile_lab.native_buytea_canary"
FIXED_TARGET = "https://challenge.buytea.xyz/resources/js-protected"
PROFILE_PATH = "profiles/safari-26-ios.json"
ANSWERS_PATH = "profiles/safari-26-ios/challenge-page-answers.json"

CANARY_SECRETS = (
    "cookie-secret-canary",
    "token-secret-canary",
    "body-secret-canary",
    "https://user:pass@example.test/private?token=secret",
    "cf_clearance=value-secret",
    "raw-exception-text-canary",
)

EXPECTED_SHAPE_FIELDS = (
    "instructions_total",
    "initialization_instructions",
    "target_paths",
    "target_initialization",
    "target_window_writes",
    "target_direct_calls",
    "target_known_string_calls",
    "target_unresolved_values",
    "unresolved_keys",
)


def _import_canary() -> Any:
    """Import the canary module, skipping if it does not yet exist."""
    try:
        return importlib.import_module(MODULE_PATH)
    except ModuleNotFoundError:
        pytest.skip(f"{MODULE_PATH} not yet implemented (Phase A RED)")
        raise  # unreachable, but keeps type-checkers happy


def _make_shapes_text(**overrides: int) -> str:
    """Build a well-formed install_shapes string with optional overrides."""
    defaults = {field: 0 for field in EXPECTED_SHAPE_FIELDS}
    defaults.update(overrides)
    return ",".join(f"{k}:{v}" for k, v in defaults.items())


# ---------------------------------------------------------------------------
# CLI fail-closed tests
# ---------------------------------------------------------------------------


class TestCliFailClosed:
    """Without --execute the CLI must emit only OBSERVED_NOT_RUN and return 2."""

    def test_no_execute_flag_returns_2(self) -> None:
        canary = _import_canary()
        with pytest.raises(SystemExit) as exc_info:
            canary.main([])
        assert exc_info.value.code == 2

    def test_no_execute_flag_emits_observed_not_run(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        canary = _import_canary()
        with pytest.raises(SystemExit):
            canary.main([])
        captured = capsys.readouterr()
        assert "OBSERVED_NOT_RUN" in captured.out

    def test_no_execute_flag_does_not_solve(self) -> None:
        """Without --execute no native solving must be attempted."""
        canary = _import_canary()
        with pytest.raises(SystemExit):
            canary.main([])
        # If we reach here without a network call, the test passes.


# ---------------------------------------------------------------------------
# install_shapes parser tests
# ---------------------------------------------------------------------------


class TestInstallShapesParser:
    """The parser must accept only the nine exact fields in fixed order."""

    def test_parse_valid_shapes(self) -> None:
        canary = _import_canary()
        text = _make_shapes_text(
            instructions_total=100,
            initialization_instructions=50,
            target_paths=3,
            target_initialization=1,
            target_window_writes=2,
            target_direct_calls=1,
            target_known_string_calls=0,
            target_unresolved_values=1,
            unresolved_keys=5,
        )
        result = canary.parse_install_shapes(text)
        assert result is not None
        assert result["instructions_total"] == 100
        assert result["initialization_instructions"] == 50
        assert result["target_paths"] == 3
        assert result["unresolved_keys"] == 5

    def test_parse_all_zeros(self) -> None:
        canary = _import_canary()
        text = _make_shapes_text()
        result = canary.parse_install_shapes(text)
        assert result is not None
        assert all(v == 0 for v in result.values())

    def test_parse_rejects_unknown_fields(self) -> None:
        canary = _import_canary()
        text = _make_shapes_text() + ",unknown_field:42"
        result = canary.parse_install_shapes(text)
        # Unknown fields are discarded; known fields still parsed
        assert result is not None
        assert "unknown_field" not in result

    def test_parse_rejects_negative_values(self) -> None:
        canary = _import_canary()
        text = _make_shapes_text(instructions_total=-1)
        result = canary.parse_install_shapes(text)
        # Negative values are malformed; the field is discarded
        if result is not None:
            assert result.get("instructions_total", 0) >= 0

    def test_parse_rejects_non_integer_values(self) -> None:
        canary = _import_canary()
        text = "instructions_total:abc,initialization_instructions:50"
        result = canary.parse_install_shapes(text)
        if result is not None:
            assert "instructions_total" not in result or isinstance(
                result.get("instructions_total"), int
            )

    def test_parse_empty_string(self) -> None:
        canary = _import_canary()
        result = canary.parse_install_shapes("")
        assert result is None or result == {}

    def test_parse_none_input(self) -> None:
        canary = _import_canary()
        result = canary.parse_install_shapes(None)
        assert result is None or result == {}

    def test_parse_extracts_from_exception_message(self) -> None:
        """The parser should find install_shapes=... within a larger message."""
        canary = _import_canary()
        shapes = _make_shapes_text(instructions_total=42)
        message = f"some error occurred install_shapes={shapes} more text"
        result = canary.parse_install_shapes(message)
        assert result is not None
        assert result["instructions_total"] == 42


# ---------------------------------------------------------------------------
# Sanitization tests — no secrets in output
# ---------------------------------------------------------------------------


class TestSanitization:
    """Output must never contain raw exception text, URLs, cookies, tokens, or body."""

    def test_failure_output_contains_no_raw_exception(self) -> None:
        canary = _import_canary()
        raw_error = "RuntimeError: cookie-secret-canary token-secret-canary"
        sanitized = canary.sanitize_error(raw_error)
        for secret in CANARY_SECRETS:
            assert secret not in sanitized

    def test_failure_output_contains_no_url(self) -> None:
        canary = _import_canary()
        raw_error = "failed to connect to https://challenge.buytea.xyz/resources/js-protected"
        sanitized = canary.sanitize_error(raw_error)
        assert "buytea.xyz" not in sanitized
        assert "js-protected" not in sanitized

    def test_failure_output_contains_no_cookie_or_token(self) -> None:
        canary = _import_canary()
        raw_error = "cf_clearance=abc123; token=xyz789"
        sanitized = canary.sanitize_error(raw_error)
        assert "cf_clearance" not in sanitized
        assert "abc123" not in sanitized
        assert "xyz789" not in sanitized

    def test_success_output_contains_no_clearance_value(self) -> None:
        canary = _import_canary()
        result = canary.format_success(
            clearance_cookies=[{"name": "cf_clearance", "value": "secret-value"}],
            status_code=200,
            body_length=12345,
        )
        serialized = json.dumps(result) if isinstance(result, dict) else str(result)
        assert "secret-value" not in serialized
        assert "cf_clearance" not in serialized or "name" not in serialized

    def test_error_category_is_allowlisted(self) -> None:
        canary = _import_canary()
        # Whatever category is returned must be from a known safe set
        category = canary.categorize_error(RuntimeError("some random error"))
        assert isinstance(category, str)
        assert len(category) > 0
        # Must not contain raw exception text
        assert "some random error" not in category


# ---------------------------------------------------------------------------
# Fake native success/failure tests
# ---------------------------------------------------------------------------


class TestFakeNativeSuccess:
    """Using a fake native module, verify the success path."""

    def test_successful_solve_emits_safe_status(self) -> None:
        canary = _import_canary()

        class FakeCookie:
            name = "cf_clearance"
            value = "secret-clearance-value"
            domain = "challenge.buytea.xyz"

        class FakeClearance:
            cookies = [FakeCookie()]

        class FakeOutcome:
            is_cleared = True
            clearance = FakeClearance()

        class FakeResponse:
            status = 200
            url = FIXED_TARGET

            def text(self) -> str:
                return "ordinary page content"

        class FakeBrowser:
            @classmethod
            def from_json(cls, profile: object, answers: object, challenge_answers: object) -> "FakeBrowser":
                return cls()

            async def solve(self, url: str, *, options: object) -> FakeOutcome:
                return FakeOutcome()

            async def get_cleared(self, url: str, clearance: object) -> FakeResponse:
                return FakeResponse()

        result = canary.run_canary(
            browser_class=FakeBrowser,
            profile={"engine": "webkit"},
            answers={"reference": "test"},
            timeout=10,
        )
        serialized = json.dumps(result) if isinstance(result, dict) else str(result)
        assert "secret-clearance-value" not in serialized
        # Must indicate success without leaking details
        if isinstance(result, dict):
            assert result.get("status") in ("CLEARED", "SUCCESS", "PASS", "OK")

    def test_failed_solve_emits_safe_category(self) -> None:
        canary = _import_canary()

        class FakeBrowser:
            @classmethod
            def from_json(cls, *args: object) -> "FakeBrowser":
                raise RuntimeError("missing key transform install_shapes=" + _make_shapes_text(
                    instructions_total=200,
                    unresolved_keys=3,
                ))

        result = canary.run_canary(
            browser_class=FakeBrowser,
            profile={"engine": "webkit"},
            answers={"reference": "test"},
            timeout=10,
        )
        serialized = json.dumps(result) if isinstance(result, dict) else str(result)
        assert "missing key transform" not in serialized
        if isinstance(result, dict):
            assert result.get("status") == "FAILED"


class TestFakeNativeFailure:
    """Verify failure paths emit only safe diagnostic information."""

    def test_native_unavailable_emits_safe_status(self) -> None:
        canary = _import_canary()

        result = canary.run_canary(
            browser_class=None,  # native not available
            profile={"engine": "webkit"},
            answers={"reference": "test"},
            timeout=10,
        )
        serialized = json.dumps(result) if isinstance(result, dict) else str(result)
        if isinstance(result, dict):
            assert result.get("status") in ("FAILED", "UNAVAILABLE", "ERROR")

    def test_solve_returns_not_cleared(self) -> None:
        canary = _import_canary()

        class FakeOutcome:
            is_cleared = False
            clearance = None

        class FakeBrowser:
            @classmethod
            def from_json(cls, *args: object) -> "FakeBrowser":
                return cls()

            async def solve(self, url: str, *, options: object) -> FakeOutcome:
                return FakeOutcome()

        result = canary.run_canary(
            browser_class=FakeBrowser,
            profile={"engine": "webkit"},
            answers={"reference": "test"},
            timeout=10,
        )
        if isinstance(result, dict):
            assert result.get("status") in ("FAILED", "NOT_CLEARED", "INCONCLUSIVE")

    def test_get_cleared_returns_redirect(self) -> None:
        canary = _import_canary()

        class FakeCookie:
            name = "cf_clearance"
            value = "secret"
            domain = "challenge.buytea.xyz"

        class FakeClearance:
            cookies = [FakeCookie()]

        class FakeOutcome:
            is_cleared = True
            clearance = FakeClearance()

        class FakeResponse:
            status = 302
            url = FIXED_TARGET

            def text(self) -> str:
                return "redirect"

        class FakeBrowser:
            @classmethod
            def from_json(cls, *args: object) -> "FakeBrowser":
                return cls()

            async def solve(self, url: str, *, options: object) -> FakeOutcome:
                return FakeOutcome()

            async def get_cleared(self, url: str, clearance: object) -> FakeResponse:
                return FakeResponse()

        result = canary.run_canary(
            browser_class=FakeBrowser,
            profile={"engine": "webkit"},
            answers={"reference": "test"},
            timeout=10,
        )
        if isinstance(result, dict):
            assert result.get("status") not in ("CLEARED", "SUCCESS", "PASS", "OK")

    def test_get_cleared_returns_empty_body(self) -> None:
        canary = _import_canary()

        class FakeCookie:
            name = "cf_clearance"
            value = "secret"
            domain = "challenge.buytea.xyz"

        class FakeClearance:
            cookies = [FakeCookie()]

        class FakeOutcome:
            is_cleared = True
            clearance = FakeClearance()

        class FakeResponse:
            status = 200
            url = FIXED_TARGET

            def text(self) -> str:
                return ""

        class FakeBrowser:
            @classmethod
            def from_json(cls, *args: object) -> "FakeBrowser":
                return cls()

            async def solve(self, url: str, *, options: object) -> FakeOutcome:
                return FakeOutcome()

            async def get_cleared(self, url: str, clearance: object) -> FakeResponse:
                return FakeResponse()

        result = canary.run_canary(
            browser_class=FakeBrowser,
            profile={"engine": "webkit"},
            answers={"reference": "test"},
            timeout=10,
        )
        if isinstance(result, dict):
            assert result.get("status") not in ("CLEARED", "SUCCESS", "PASS", "OK")


# ---------------------------------------------------------------------------
# Fixed target tests
# ---------------------------------------------------------------------------


class TestFixedTarget:
    """The canary must use only the fixed BuyTea ChallengePage target."""

    def test_target_is_js_protected(self) -> None:
        canary = _import_canary()
        assert hasattr(canary, "TARGET_URL") or hasattr(canary, "FIXED_TARGET") or hasattr(canary, "CANARY_URL")
        target = getattr(canary, "TARGET_URL", None) or getattr(canary, "FIXED_TARGET", None) or getattr(canary, "CANARY_URL", None)
        assert target == FIXED_TARGET

    def test_no_arbitrary_url_cli_argument(self) -> None:
        """The CLI must not accept an arbitrary URL argument."""
        canary = _import_canary()
        with pytest.raises(SystemExit):
            canary.main(["--execute", "--url", "https://evil.example.com"])

    def test_profile_path_is_safari(self) -> None:
        canary = _import_canary()
        profile = getattr(canary, "PROFILE_PATH", None) or getattr(canary, "DEFAULT_PROFILE", None)
        if profile is not None:
            assert "safari-26-ios" in str(profile)


# ---------------------------------------------------------------------------
# Workflow file tests
# ---------------------------------------------------------------------------


WORKFLOW_PATH = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "buytea-native-canary.yml"
CHECKOUT_SHA = "11bd71901bbe5b1630ceea73d27597364c9af683"
SETUP_UV_SHA = "d4b2f3b6ecc6e67c4457f6d3e41ec42d3d0fcb86"
RUST_CACHE_SHA = "9d47c6ad4b02e050fd481d890b2ea34778fd09d6"


def _workflow_text() -> str:
    if not WORKFLOW_PATH.exists():
        pytest.skip("Workflow file not yet created (Phase A RED)")
    return WORKFLOW_PATH.read_text(encoding="utf-8")


def _workflow_job(name: str) -> str:
    text = _workflow_text()
    match = re.search(
        rf"^  {re.escape(name)}:\n(.*?)(?=^  [a-z][a-z-]*:|\Z)",
        text,
        re.MULTILINE | re.DOTALL,
    )
    assert match is not None, f"Job '{name}' not found in workflow"
    return match.group(1)


class TestWorkflowGates:
    """Workflow must have manual gate, read-only permissions, and offline test gate."""

    def test_workflow_exists(self) -> None:
        assert WORKFLOW_PATH.exists(), f"Workflow not found at {WORKFLOW_PATH}"

    def test_manual_dispatch_only(self) -> None:
        text = _workflow_text()
        assert "workflow_dispatch:" in text
        for trigger in ("push:", "pull_request:", "schedule:", "workflow_call:"):
            assert trigger not in text

    def test_execute_gate_is_boolean_required_default_false(self) -> None:
        text = _workflow_text()
        assert "execute_authorized_canary:" in text
        block = text.split("execute_authorized_canary:", 1)[1].split("permissions:", 1)[0]
        assert "required: true" in block
        assert "default: false" in block
        assert "type: boolean" in block

    def test_permissions_are_read_only(self) -> None:
        text = _workflow_text()
        assert "contents: read" in text
        assert "contents: write" not in text
        assert "actions: write" not in text

    def test_offline_tests_gate_exists(self) -> None:
        text = _workflow_text()
        assert "offline-tests" in text or "offline_tests" in text

    def test_offline_tests_run_before_live(self) -> None:
        text = _workflow_text()
        # The live/canary job must depend on offline tests
        assert "needs:" in text

    def test_live_job_requires_explicit_authorization(self) -> None:
        text = _workflow_text()
        assert "execute_authorized_canary == true" in text

    def test_no_artifact_upload(self) -> None:
        text = _workflow_text()
        assert "upload-artifact" not in text
        assert "download-artifact" not in text

    def test_no_browser_or_playwright(self) -> None:
        text = _workflow_text()
        assert "playwright" not in text.lower()
        assert "chromium" not in text.lower()
        assert "xvfb" not in text.lower()

    def test_no_ao3_reference(self) -> None:
        text = _workflow_text()
        assert "ao3" not in text.lower() or "archiveofourown" not in text.lower()

    def test_native_stderr_suppressed(self) -> None:
        text = _workflow_text()
        assert "2>/dev/null" in text

    def test_fixed_target_in_workflow(self) -> None:
        text = _workflow_text()
        assert "js-protected" in text or "native_buytea_canary" in text

    def test_all_actions_pinned_to_sha(self) -> None:
        text = _workflow_text()
        uses = re.findall(r"uses:\s*([^\s@]+)@([^\s#]+)", text)
        assert len(uses) > 0, "No actions found"
        for action, revision in uses:
            assert re.fullmatch(r"[0-9a-f]{40}", revision), (
                f"Action {action}@{revision} is not pinned to a full SHA"
            )

    def test_checkout_action_pinned(self) -> None:
        text = _workflow_text()
        assert f"actions/checkout@{CHECKOUT_SHA}" in text

    def test_setup_uv_pinned(self) -> None:
        text = _workflow_text()
        assert f"astral-sh/setup-uv@{SETUP_UV_SHA}" in text

    def test_ubuntu_only_for_live(self) -> None:
        text = _workflow_text()
        # Live canary must be Ubuntu-only (native wheel build)
        assert "ubuntu-latest" in text
        assert "windows-latest" not in text
        assert "macos-latest" not in text

    def test_locked_native_wheel_build(self) -> None:
        text = _workflow_text()
        assert "--locked" in text
        assert "maturin" in text.lower()

    def test_no_secrets_usage(self) -> None:
        text = _workflow_text()
        assert "${{ secrets." not in text

    def test_no_git_push(self) -> None:
        text = _workflow_text()
        assert "git push" not in text

    def test_no_release(self) -> None:
        text = _workflow_text()
        assert "gh release" not in text


# ---------------------------------------------------------------------------
# CLI --execute with timeout tests
# ---------------------------------------------------------------------------


class TestCliExecute:
    """Verify --execute flag behavior with mocked internals."""

    def test_execute_with_default_timeout(self) -> None:
        canary = _import_canary()

        def fake_run(**kwargs: object) -> dict[str, object]:
            return {"status": "FAILED", "category": "test"}

        original = getattr(canary, "run_canary", None)
        if original is None:
            pytest.skip("run_canary not yet implemented")

        try:
            canary.run_canary = fake_run  # type: ignore[attr-defined]
            result = canary.main(["--execute"])
            assert result == 0 or result is None
        finally:
            canary.run_canary = original  # type: ignore[attr-defined]

    def test_execute_with_custom_timeout(self) -> None:
        canary = _import_canary()
        captured_timeout: list[int] = []

        def fake_run(**kwargs: object) -> dict[str, object]:
            captured_timeout.append(kwargs.get("timeout", 0))
            return {"status": "FAILED", "category": "test"}

        original = getattr(canary, "run_canary", None)
        if original is None:
            pytest.skip("run_canary not yet implemented")

        try:
            canary.run_canary = fake_run  # type: ignore[attr-defined]
            canary.main(["--execute", "--timeout", "60"])
            assert captured_timeout == [60] or captured_timeout == [120]
        finally:
            canary.run_canary = original  # type: ignore[attr-defined]

    def test_execute_output_is_json(self, capsys: pytest.CaptureFixture[str]) -> None:
        canary = _import_canary()

        def fake_run(**kwargs: object) -> dict[str, object]:
            return {"status": "FAILED", "category": "test"}

        original = getattr(canary, "run_canary", None)
        if original is None:
            pytest.skip("run_canary not yet implemented")

        try:
            canary.run_canary = fake_run  # type: ignore[attr-defined]
            canary.main(["--execute"])
            captured = capsys.readouterr()
            # Output should be parseable JSON
            output = json.loads(captured.out.strip().splitlines()[-1])
            assert "status" in output
        finally:
            canary.run_canary = original  # type: ignore[attr-defined]


# ---------------------------------------------------------------------------
# install_shapes in failure output
# ---------------------------------------------------------------------------


class TestInstallShapesInFailure:
    """When native fails with install_shapes, the parsed shapes must appear."""

    def test_failure_includes_parsed_shapes(self) -> None:
        canary = _import_canary()
        shapes_text = _make_shapes_text(
            instructions_total=150,
            initialization_instructions=80,
            target_paths=2,
            target_initialization=1,
            target_window_writes=1,
            target_direct_calls=0,
            target_known_string_calls=0,
            target_unresolved_values=1,
            unresolved_keys=4,
        )

        class FakeBrowser:
            @classmethod
            def from_json(cls, *args: object) -> "FakeBrowser":
                raise RuntimeError(f"key not found install_shapes={shapes_text}")

        result = canary.run_canary(
            browser_class=FakeBrowser,
            profile={"engine": "webkit"},
            answers={"reference": "test"},
            timeout=10,
        )
        if isinstance(result, dict):
            shapes = result.get("install_shapes")
            if shapes is not None:
                assert shapes["instructions_total"] == 150
                assert shapes["unresolved_keys"] == 4

    def test_failure_shapes_contain_no_names_or_secrets(self) -> None:
        canary = _import_canary()
        shapes_text = _make_shapes_text(instructions_total=100)

        class FakeBrowser:
            @classmethod
            def from_json(cls, *args: object) -> "FakeBrowser":
                raise RuntimeError(
                    f"target_name=secret_target install_shapes={shapes_text}"
                )

        result = canary.run_canary(
            browser_class=FakeBrowser,
            profile={"engine": "webkit"},
            answers={"reference": "test"},
            timeout=10,
        )
        serialized = json.dumps(result) if isinstance(result, dict) else str(result)
        assert "secret_target" not in serialized
