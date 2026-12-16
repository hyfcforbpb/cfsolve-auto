"""Offline GitHub Actions gates for the normal-Chrome candidate workflow."""

from __future__ import annotations

from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "chrome-clean-capture.yml"
CHECKOUT = "11bd71901bbe5b1630ceea73d27597364c9af683"
SETUP_UV = "d4b2f3b6ecc6e67c4457f6d3e41ec42d3d0fcb86"
UPLOAD = "ea165f8d65b6e75b540449e92b4886f43607fa02"
RUST_CACHE = "9d47c6ad4b02e050fd481d890b2ea34778fd09d6"


def workflow() -> str:
    return WORKFLOW.read_text(encoding="utf-8")


def job(name: str) -> str:
    match = re.search(
        rf"^  {re.escape(name)}:\n(.*?)(?=^  [a-z][a-z-]*:|\Z)",
        workflow(),
        re.MULTILINE | re.DOTALL,
    )
    assert match is not None, name
    return match.group(1)


def step(job_name: str, name: str) -> str:
    match = re.search(
        rf"^      - name: {re.escape(name)}\n(.*?)(?=^      - |\Z)",
        job(job_name),
        re.MULTILINE | re.DOTALL,
    )
    assert match is not None, (job_name, name)
    return match.group(0)


def test_dispatch_is_the_only_opt_in_and_defaults_to_offline() -> None:
    text = workflow()
    assert text.startswith("name: Chrome Clean Candidate\n")
    assert "workflow_dispatch:" in text
    assert "execute_authorized_capture:" in text
    input_block = text.split("execute_authorized_capture:", 1)[1].split("permissions:", 1)[0]
    assert "required: true" in input_block
    assert "default: false" in input_block
    assert "type: boolean" in input_block
    for trigger in ("push:", "pull_request:", "schedule:", "workflow_call:"):
        assert trigger not in text


def test_permissions_concurrency_and_no_publication_or_secret_configuration() -> None:
    text = workflow()
    assert "permissions:\n  contents: read\n  actions: read" in text
    assert "concurrency:" in text
    assert "cancel-in-progress: false" in text
    assert "cancel-in-progress: true" not in text
    for forbidden in (
        "${{ secrets.",
        "${{ vars.",
        "release_gate",
        "promote",
        "previous_stable",
        "gh release",
        "git push",
        "pypa/gh-action-pypi-publish",
    ):
        assert forbidden not in text


def test_offline_job_runs_only_the_two_offline_test_files() -> None:
    offline = job("offline-tests")
    assert "runs-on: ubuntu-latest" in offline
    assert (
        "uv run --extra dev pytest "
        "tests/profile_lab/test_normal_chrome.py "
        "tests/profile_lab/test_chrome_clean_workflow.py -v"
    ) in offline
    for forbidden in ("playwright", "choco", "windows-latest", "--execute", "upload-artifact"):
        assert forbidden not in offline


def test_live_job_is_windows_and_hard_gated_by_offline_success_and_explicit_input() -> None:
    live = job("live-candidate")
    assert "runs-on: windows-latest" in live
    assert "needs: [offline-tests]" in live
    assert "if: inputs.execute_authorized_capture == true" in live
    assert "if: inputs.execute_authorized_capture == true" not in job("offline-tests")


def test_live_job_installs_requested_browser_and_locked_native_wheel() -> None:
    live = job("live-candidate")
    for command in (
        "choco install llvm cmake --no-progress -y",
        "uv sync --extra dev",
        "uv pip install --python .venv/Scripts/python.exe playwright==1.66.0",
        "uv run playwright install chromium",
        "uv run --with maturin==1.16.0 maturin build --release --locked "
        "--manifest-path bindings/python/Cargo.toml --out dist",
        "uv pip install --python .venv/Scripts/python.exe --no-deps dist/*.whl",
    ):
        assert command in live
    assert 'python -m tools.profile_lab.normal_chrome --execute --protocol "${{ matrix.protocol }}"' in live
    assert '--output "chrome-clean-candidate-${{ matrix.protocol }}"' in live


def test_live_protocol_matrix_legs_do_not_cancel_or_depend_on_each_other() -> None:
    live = job("live-candidate")
    assert "strategy:" in live
    assert "fail-fast: false" in live
    assert "protocol: [turnstile, challenge_page]" in live
    assert live.count("needs:") == 1
    assert "needs: [offline-tests]" in live
    assert "needs.live-candidate" not in live
    assert '--protocol "${{ matrix.protocol }}"' in live


def test_rust_cache_uses_ci_pin_and_precedes_native_build() -> None:
    live = job("live-candidate")
    cache = f"uses: Swatinem/rust-cache@{RUST_CACHE}  # v2.7.8"
    assert cache in live
    assert live.index(cache) < live.index("maturin build --release --locked")
    assert "Swatinem/rust-cache@" not in job("offline-tests")


def test_capture_explicitly_uses_playwright_chromium_160_executable_without_launch() -> None:
    capture = step("live-candidate", "Capture and validate normal-Chrome candidate")
    assert "from playwright.sync_api import sync_playwright" in capture
    assert "with sync_playwright() as p:" in capture
    assert "print(p.chromium.executable_path)" in capture
    assert '--chrome "$CHROME_PATH"' in capture
    assert ".launch(" not in capture


def test_every_action_uses_a_verified_full_sha() -> None:
    text = workflow()
    uses = re.findall(r"uses:\s*([^\s@]+)@([^\s#]+)", text)
    assert uses
    assert all(re.fullmatch(r"[0-9a-f]{40}", revision) for _, revision in uses)
    assert f"actions/checkout@{CHECKOUT}" in text
    assert f"astral-sh/setup-uv@{SETUP_UV}" in text
    assert f"actions/upload-artifact@{UPLOAD}" in text
    assert f"Swatinem/rust-cache@{RUST_CACHE}" in text


def test_upload_is_success_only_and_strictly_candidate_scoped() -> None:
    upload = step("live-candidate", "Upload sanitized experimental candidate")
    assert "if: success()" in upload
    assert "name: chrome-clean-candidate-${{ matrix.protocol }}-${{ github.run_id }}-${{ github.run_attempt }}" in upload
    assert "path: chrome-clean-candidate-${{ matrix.protocol }}/" in upload
    assert "if-no-files-found: error" in upload
    for forbidden in ("raw", "session", "bodies", "ca-key", "ca-cert", "dist/", ".venv"):
        assert forbidden not in upload
    assert len(re.findall(r"^\s+path:", upload, re.MULTILINE)) == 1


def test_live_job_cannot_upload_when_capture_or_acceptance_fails() -> None:
    live = job("live-candidate")
    run = step("live-candidate", "Capture and validate normal-Chrome candidate")
    upload = step("live-candidate", "Upload sanitized experimental candidate")
    assert "continue-on-error" not in run
    assert "if: success()" in upload
    assert live.index("Capture and validate normal-Chrome candidate") < live.index(
        "Upload sanitized experimental candidate"
    )
