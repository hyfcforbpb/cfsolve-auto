"""Offline GitHub Actions gates for the normal-Chrome candidate workflow."""

from __future__ import annotations

from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "chrome-clean-capture.yml"
CHECKOUT = "11bd71901bbe5b1630ceea73d27597364c9af683"
SETUP_UV = "d4b2f3b6ecc6e67c4457f6d3e41ec42d3d0fcb86"
UPLOAD = "ea165f8d65b6e75b540449e92b4886f43607fa02"
DOWNLOAD = "d3f86a106a0bac45b974a628896c90dbdf5c8093"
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
    protocol_block = text.split("\n      protocol:", 1)[1].split("permissions:", 1)[0]
    assert "required: true" in protocol_block
    assert "default: both" in protocol_block
    assert "type: choice" in protocol_block
    for option in ("- both", "- turnstile", "- challenge_page"):
        assert option in protocol_block
    runner_block = text.split("\n      runner:", 1)[1].split("permissions:", 1)[0]
    assert "required: true" in runner_block
    assert "default: ubuntu" in runner_block
    assert "type: choice" in runner_block
    for option in ("- ubuntu", "- windows"):
        assert option in runner_block
    reuse_run = text.split("\n      reuse_wheel_run_id:", 1)[1].split("\n      reuse_wheel_attempt:", 1)[0]
    assert "required: false" in reuse_run
    assert 'default: ""' in reuse_run
    assert "type: string" in reuse_run
    reuse_attempt = text.split("\n      reuse_wheel_attempt:", 1)[1].split("permissions:", 1)[0]
    assert "required: false" in reuse_attempt
    assert "default: 1" in reuse_attempt
    assert "type: number" in reuse_attempt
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


def test_live_and_native_jobs_use_the_selected_runner_os() -> None:
    live = job("live-candidate")
    native = job("native-wheel")
    runs_on = "runs-on: ${{ inputs.runner == 'ubuntu' && 'ubuntu-latest' || 'windows-latest' }}"
    assert runs_on in live
    assert runs_on in native
    assert "needs: [offline-tests, native-wheel]" in live
    assert "needs: [offline-tests]" in native
    assert "inputs.execute_authorized_capture == true" in live
    assert "inputs.execute_authorized_capture == true" in native
    assert "if: inputs.execute_authorized_capture == true" not in job("offline-tests")


def test_native_wheel_job_builds_and_uploads_exactly_one_short_lived_wheel() -> None:
    native = job("native-wheel")
    for command in (
        "uv sync --extra dev",
        "uv run --with maturin==1.16.0 maturin build --release --locked "
        "--manifest-path bindings/python/Cargo.toml --out dist",
        "set -- dist/*.whl",
        'test "$#" -eq 1',
        'test -f "$1"',
    ):
        assert command in native
    windows = step("native-wheel", "Install Windows native build prerequisites")
    assert "if: inputs.runner == 'windows'" in windows
    assert "choco install llvm cmake --no-progress -y" in windows
    ubuntu = step("native-wheel", "Install Ubuntu native build prerequisites")
    assert "if: inputs.runner == 'ubuntu'" in ubuntu
    assert "sudo apt-get update" in ubuntu
    assert "sudo apt-get install -y cmake clang libclang-dev" in ubuntu
    assert "rustup toolchain install" in ubuntu
    upload = step("native-wheel", "Upload shared native wheel")
    assert "if: success()" in upload
    assert "name: native-wheel-${{ inputs.runner }}-${{ github.run_id }}-${{ github.run_attempt }}" in upload
    assert "path: dist/*.whl" in upload
    assert "if-no-files-found: error" in upload
    assert "retention-days: 1" in upload
    for forbidden in ("candidate", "raw", "session", "ca-key", "ca-cert"):
        assert forbidden not in upload
    assert len(re.findall(r"^\s+path:", upload, re.MULTILINE)) == 1


def test_live_downloads_and_installs_shared_wheel_without_rebuilding() -> None:
    live = job("live-candidate")
    python = ".venv/${{ inputs.runner == 'ubuntu' && 'bin/python' || 'Scripts/python.exe' }}"
    for command in (
        "uv sync --extra dev",
        f'uv pip install --python "{python}" playwright==1.66.0',
        "uv run playwright install chromium",
        f'uv pip install --python "{python}" --no-deps dist/*.whl',
    ):
        assert command in live
    assert "bin/python" in live
    assert "Scripts/python.exe" in live
    for forbidden in ("maturin build", "choco install", "Swatinem/rust-cache"):
        assert forbidden not in live
    download = step("live-candidate", "Download shared native wheel")
    assert f"uses: actions/download-artifact@{DOWNLOAD}" in download
    assert "name: native-wheel-${{ inputs.runner }}-${{ github.run_id }}-${{ github.run_attempt }}" in download
    assert "path: dist" in download
    install = step("live-candidate", "Install downloaded native wheel")
    capture = step("live-candidate", "Capture and validate normal-Chrome candidate")
    assert live.index(download) < live.index(install) < live.index(capture)
    assert 'python -m tools.profile_lab.normal_chrome --execute --protocol "${{ matrix.protocol }}"' in live
    assert '--output "chrome-clean-candidate-${{ inputs.runner }}-${{ matrix.protocol }}"' in live


def test_optional_wheel_reuse_skips_build_and_downloads_only_named_wheel() -> None:
    native_header = job("native-wheel").split("steps:", 1)[0]
    assert "inputs.reuse_wheel_run_id == ''" in native_header
    live = job("live-candidate")
    live_header = live.split("steps:", 1)[0]
    assert "always()" in live_header
    assert "needs.offline-tests.result == 'success'" in live_header
    assert "needs.native-wheel.result == 'success'" in live_header
    assert "inputs.reuse_wheel_run_id != '' && needs.native-wheel.result == 'skipped'" in live_header
    current = step("live-candidate", "Download shared native wheel")
    assert "inputs.reuse_wheel_run_id == ''" in current
    reused = step("live-candidate", "Download reused native wheel")
    assert "inputs.reuse_wheel_run_id != ''" in reused
    assert f"uses: actions/download-artifact@{DOWNLOAD}" in reused
    assert "name: native-wheel-${{ inputs.runner }}-${{ inputs.reuse_wheel_run_id }}-${{ inputs.reuse_wheel_attempt }}" in reused
    assert "run-id: ${{ inputs.reuse_wheel_run_id }}" in reused
    assert "github-token: ${{ github.token }}" in reused
    assert "path: dist" in reused
    for forbidden in ("candidate", "answers", "raw", "session", "ca-key"):
        assert forbidden not in reused
    install = step("live-candidate", "Install downloaded native wheel")
    assert live.index(current) < live.index(install)
    assert live.index(reused) < live.index(install)


def test_live_protocol_matrix_legs_do_not_cancel_or_depend_on_each_other() -> None:
    live = job("live-candidate")
    assert "strategy:" in live
    assert "fail-fast: false" in live
    assert "protocol: [turnstile, challenge_page]" in live
    assert live.count("needs:") == 1
    assert "needs: [offline-tests, native-wheel]" in live
    assert "needs.live-candidate" not in live
    assert "inputs.protocol == 'both' || inputs.protocol == matrix.protocol" in live
    assert '--protocol "${{ matrix.protocol }}"' in live


def test_protocol_choice_is_applied_to_every_matrix_step_not_prematrix_job_if() -> None:
    live = job("live-candidate")
    job_header, steps = live.split("steps:", 1)
    assert "matrix.protocol" not in job_header
    selection = "inputs.protocol == 'both' || inputs.protocol == matrix.protocol"
    blocks = re.split(r"(?m)^      - ", steps)[1:]
    assert len(blocks) >= 6
    for block in blocks:
        assert selection in block, block


def test_rust_cache_uses_ci_pin_and_saves_only_after_successful_wheel_job() -> None:
    native = job("native-wheel")
    cache = f"uses: Swatinem/rust-cache@{RUST_CACHE}  # v2.7.8"
    assert cache in native
    assert "cache-on-failure: false" in native
    assert native.index(cache) < native.index("maturin build --release --locked")
    assert "Swatinem/rust-cache@" not in job("offline-tests")
    assert "Swatinem/rust-cache@" not in job("live-candidate")


def test_ubuntu_live_installs_dependencies_and_runs_headed_under_xvfb() -> None:
    dependencies = step("live-candidate", "Install locked maintenance browser dependencies")
    assert "sudo apt-get install -y xvfb" in dependencies
    assert "uv run playwright install --with-deps chromium" in dependencies
    assert "uv run playwright install chromium" in dependencies
    capture = step("live-candidate", "Capture and validate normal-Chrome candidate")
    assert "RUNNER_PREFIX=(xvfb-run -a)" in capture
    assert '"${RUNNER_PREFIX[@]}" uv run python -m tools.profile_lab.normal_chrome' in capture
    for forbidden in ("--headless", "remote-debugging", "connect_over_cdp", "--enable-automation", ".launch("):
        assert forbidden not in capture


def test_capture_explicitly_uses_playwright_chromium_160_executable_without_launch() -> None:
    capture = step("live-candidate", "Capture and validate normal-Chrome candidate")
    assert "from playwright.sync_api import sync_playwright" in capture
    assert "with sync_playwright() as p:" in capture
    assert "print(p.chromium.executable_path)" in capture
    assert '--chrome "$CHROME_PATH"' in capture
    assert "2>/dev/null" in capture
    assert "2>&1" not in capture
    assert "1>/dev/null" not in capture
    assert "&>/dev/null" not in capture
    assert ".launch(" not in capture


def test_every_action_uses_a_verified_full_sha() -> None:
    text = workflow()
    uses = re.findall(r"uses:\s*([^\s@]+)@([^\s#]+)", text)
    assert uses
    assert all(re.fullmatch(r"[0-9a-f]{40}", revision) for _, revision in uses)
    assert f"actions/checkout@{CHECKOUT}" in text
    assert f"astral-sh/setup-uv@{SETUP_UV}" in text
    assert f"actions/upload-artifact@{UPLOAD}" in text
    assert f"actions/download-artifact@{DOWNLOAD}" in text
    assert f"Swatinem/rust-cache@{RUST_CACHE}" in text


def test_upload_is_success_only_and_strictly_candidate_scoped() -> None:
    upload = step("live-candidate", "Upload sanitized experimental candidate")
    assert "if: success()" in upload
    assert "name: chrome-clean-candidate-${{ inputs.runner }}-${{ matrix.protocol }}-${{ github.run_id }}-${{ github.run_attempt }}" in upload
    assert "path: chrome-clean-candidate-${{ inputs.runner }}-${{ matrix.protocol }}/" in upload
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
