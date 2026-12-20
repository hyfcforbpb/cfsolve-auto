"""Offline contracts for GitHub Actions efficiency improvements.

Validates that caching, parallelization, and build-reuse patterns are present
in the workflow YAML files.  No network, browser, or native extension is used.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"

CI_YML = WORKFLOWS / "ci.yml"
NATIVE_DIFF_YML = WORKFLOWS / "native-differential.yml"
CANARY_YML = WORKFLOWS / "buytea-native-canary.yml"


def _read(path: Path) -> str:
    if not path.exists():
        pytest.skip(f"{path.name} not found")
    return path.read_text(encoding="utf-8")


# ── uv dependency caching ────────────────────────────────────────────────────


class TestUvCaching:
    """setup-uv must have enable-cache and cache-dependency-glob on every job."""

    @pytest.mark.parametrize("path", [CI_YML, NATIVE_DIFF_YML, CANARY_YML])
    def test_setup_uv_has_cache_enabled(self, path: Path) -> None:
        text = _read(path)
        # Every setup-uv usage must have enable-cache: true
        uv_blocks = re.findall(
            r"uses:\s*astral-sh/setup-uv@[^\n]+\n(?:\s+with:\n(?:\s+\S+:.*\n)+)?",
            text,
        )
        assert len(uv_blocks) > 0, f"No setup-uv found in {path.name}"
        for block in uv_blocks:
            assert "enable-cache: true" in block, (
                f"setup-uv missing enable-cache in {path.name}:\n{block}"
            )
            assert "cache-dependency-glob" in block, (
                f"setup-uv missing cache-dependency-glob in {path.name}:\n{block}"
            )


# ── Rust cache shared keys ───────────────────────────────────────────────────


class TestRustCacheSharedKeys:
    """rust-cache must use shared-key for cross-job cache reuse."""

    def test_ci_clippy_and_cargo_tests_share_key(self) -> None:
        text = _read(CI_YML)
        cache_blocks = re.findall(
            r"uses:\s*Swatinem/rust-cache@[^\n]+\n\s+with:\n(?:\s+\S+:.*\n)+",
            text,
        )
        assert len(cache_blocks) >= 2, "CI must have at least 2 rust-cache steps"
        for block in cache_blocks:
            assert "shared-key: ci-rust" in block, (
                f"CI rust-cache missing shared-key: ci-rust:\n{block}"
            )

    def test_native_differential_has_shared_key(self) -> None:
        text = _read(NATIVE_DIFF_YML)
        assert "shared-key: differential-rust" in text

    def test_canary_has_shared_keys(self) -> None:
        text = _read(CANARY_YML)
        assert "shared-key: canary-rust" in text
        assert "shared-key: v8-reference-rust" in text

    @pytest.mark.parametrize("path", [CI_YML, NATIVE_DIFF_YML, CANARY_YML])
    def test_cache_on_failure_disabled(self, path: Path) -> None:
        text = _read(path)
        cache_blocks = re.findall(
            r"uses:\s*Swatinem/rust-cache@[^\n]+\n\s+with:\n(?:\s+\S+:.*\n)+",
            text,
        )
        for block in cache_blocks:
            assert "cache-on-failure: false" in block, (
                f"rust-cache must have cache-on-failure: false in {path.name}"
            )


# ── Playwright browser caching ───────────────────────────────────────────────


class TestPlaywrightCaching:
    """native-differential must cache the Playwright browser download."""

    def test_playwright_cache_present(self) -> None:
        text = _read(NATIVE_DIFF_YML)
        assert "~/.cache/ms-playwright" in text
        assert "playwright-chromium-1.66.0" in text

    def test_playwright_cache_uses_actions_cache(self) -> None:
        text = _read(NATIVE_DIFF_YML)
        # Find the cache step for Playwright
        assert "Cache Playwright browsers" in text
        assert "actions/cache@" in text


# ── npm dependency caching ───────────────────────────────────────────────────


class TestNpmCaching:
    """native-differential must cache npm differential dependencies."""

    def test_npm_cache_present(self) -> None:
        text = _read(NATIVE_DIFF_YML)
        assert "Cache npm differential dependencies" in text
        assert "node_modules" in text
        assert "package-lock.json" in text


# ── Native build lifecycle ───────────────────────────────────────────────────


class TestNativeBuildLifecycle:
    """Native build must not leak a background process across steps."""

    def test_no_background_cargo_process(self) -> None:
        text = _read(NATIVE_DIFF_YML)
        assert "Start native build in background" not in text
        assert "/tmp/native-build.pid" not in text
        assert 'wait "$BUILD_PID"' not in text

    def test_build_precedes_replay(self) -> None:
        text = _read(NATIVE_DIFF_YML)
        assert "Build and unit-test native replay example" in text
        assert "Run native replay against the same decoded script and program" in text

    def test_build_and_capture_same_job(self) -> None:
        """Build and capture must be in the SAME job, not separate jobs."""
        text = _read(NATIVE_DIFF_YML)
        # There should be exactly one job that contains both the build and capture
        job_match = re.search(
            r"chrome-and-native-differential:\n(.*?)(?=^  [a-z]|\Z)",
            text,
            re.MULTILINE | re.DOTALL,
        )
        assert job_match is not None
        job_text = job_match.group(1)
        assert "Build and unit-test native replay example" in job_text
        assert "Capture the raw orchestrator" in job_text
        assert "Run native replay against the same decoded script and program" in job_text

    def test_no_artifact_upload_of_raw_data(self) -> None:
        """Raw snapshots must never cross job boundaries via artifacts."""
        text = _read(NATIVE_DIFF_YML)
        assert "upload-artifact" not in text
        assert "download-artifact" not in text


# ── Build reuse (no double compilation) ──────────────────────────────────────


class TestBuildReuse:
    """cargo test + cargo build must share compilation artifacts."""

    def test_test_and_build_combined(self) -> None:
        """cargo test and cargo build --release must be in the same step."""
        text = _read(NATIVE_DIFF_YML)
        # They should be chained with && in the background build step
        assert "cargo test --example native_replay --locked &&" in text
        assert "cargo build --release --example native_replay --locked" in text

    def test_single_build_step(self) -> None:
        """The example has exactly one build step."""
        text = _read(NATIVE_DIFF_YML)
        assert text.count("Build and unit-test native replay example") == 1


# ── Fail-closed behavior preserved ───────────────────────────────────────────


class TestFailClosedPreserved:
    """All existing safety gates must remain intact."""

    def test_differential_verdict_gate(self) -> None:
        text = _read(NATIVE_DIFF_YML)
        # Gate must accept both MATCH (no payload) and PAYLOAD_MATCH (payload agrees).
        assert 'if [ "$VERDICT" != "MATCH" ] && [ "$VERDICT" != "PAYLOAD_MATCH" ]' in text
        assert "exit 1" in text

    def test_differential_verdict_gate_rejects_payload_divergence(self) -> None:
        """PAYLOAD_DIVERGENCE and all failure verdicts must still exit 1."""
        text = _read(NATIVE_DIFF_YML)
        # The gate must NOT accept PAYLOAD_DIVERGENCE, PAYLOAD_COUNT_DIVERGENCE,
        # PAYLOAD_MISSING, ENTRY_DIVERGENCE, OPCODE_DIVERGENCE, NATIVE_FAILURE,
        # SNAPSHOT_INVALID, NATIVE_INVALID, or any PREFIX_FALLBACK variant.
        assert 'PAYLOAD_DIVERGENCE' not in text.split('if [ "$VERDICT"')[1].split('exit 1')[0]
        assert 'PAYLOAD_COUNT_DIVERGENCE' not in text.split('if [ "$VERDICT"')[1].split('exit 1')[0]
        assert 'PAYLOAD_MISSING' not in text.split('if [ "$VERDICT"')[1].split('exit 1')[0]

    def test_cleanup_always_runs(self) -> None:
        text = _read(NATIVE_DIFF_YML)
        assert "if: always()" in text
        assert "Remove runner-local raw artifacts" in text

    def test_cleanup_pkill_does_not_match_own_shell(self) -> None:
        text = _read(NATIVE_DIFF_YML)
        assert "pkill -f '[c]dp-differential-profile' || true" in text
        assert "pkill -f '/tmp/cdp-differential-profile'" not in text

    def test_offline_tests_gate(self) -> None:
        text = _read(NATIVE_DIFF_YML)
        assert "needs: [offline-tests]" in text
        assert "execute_authorized_differential == true" in text

    def test_canary_offline_gate(self) -> None:
        text = _read(CANARY_YML)
        assert "needs: [offline-tests]" in text
        assert "execute_authorized_canary == true" in text

    def test_ci_gate_preserved(self) -> None:
        text = _read(CI_YML)
        assert "ci-gate:" in text
        assert "if: always()" in text
        assert "needs.python-tests.result" in text
        assert "needs.clippy.result" in text
        assert "needs.cargo-tests.result" in text

    def test_headed_browser_requirement(self) -> None:
        """The headed Chromium under xvfb requirement must be preserved."""
        text = _read(NATIVE_DIFF_YML)
        assert "xvfb-run" in text
        assert "--remote-debugging-port=9222" in text
        assert "--no-sandbox" in text

    def test_no_raw_data_in_cache(self) -> None:
        """Cache paths must never include raw scripts, snapshots, or cookies."""
        text = _read(NATIVE_DIFF_YML)
        cache_blocks = re.findall(
            r"uses:\s*actions/cache@[^\n]+\n\s+with:\n(?:\s+\S+:.*\n)+",
            text,
        )
        for block in cache_blocks:
            assert "orchestrator" not in block.lower()
            assert "snapshot" not in block.lower()
            assert "cookie" not in block.lower()
            assert "raw" not in block.lower()
            assert "decoded" not in block.lower()

    def test_payload_projection_uses_runner_paths(self) -> None:
        text = _read(NATIVE_DIFF_YML)
        assert 'uv run python - "$DV_DIR/out/chrome-state.json" "$DV_DIR/out/opcode43-snapshot.json"' in text
        assert 'Path("$DV_DIR/' not in text

    def test_executor_failure_summary_is_bounded(self) -> None:
        text = _read(NATIVE_DIFF_YML)
        assert 'if "stage" in result:' in text
        assert 'machine_error_kind' in text
        assert '"finding_vm", "session", "dispatch", "other"' in text


class TestHybridProjection:
    def test_corrected_hybrid_capture_feeds_strict_native_projection(self) -> None:
        text = _read(NATIVE_DIFF_YML)
        capture = text.index('uv run python "$DV_DIR/cdp_hybrid_v3.py"')
        projection = text.index("uv run python -m tools.profile_lab.hybrid_projector")
        payload = text.index("payload_projector.project(raw)")
        assert capture < projection < payload
        assert '"$DV_DIR/out/probe-trace.json"' in text[capture:projection]
        assert '"$DV_DIR/out/corrected-snapshot.json"' in text[capture:payload]
        assert '"$BUYTEA_DIR/orchestrator.decoded.js"' in text[capture:payload]
        assert "runtime-identify.cjs" not in text
        assert "tools.profile_lab.opcode43_projector" not in text

    def test_offline_gate_includes_hybrid_projector_tests(self) -> None:
        text = _read(NATIVE_DIFF_YML)
        assert "tests/profile_lab/test_hybrid_projector.py" in text
        offline_job = text.split("chrome-and-native-differential:", 1)[0]
        assert "websocket-client==1.9.0" in offline_job
