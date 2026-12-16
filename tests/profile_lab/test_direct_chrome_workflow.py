"""Pure-offline gates for the GitHub-only direct Chrome A/B workflow."""

from __future__ import annotations

from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "chrome-direct-probe.yml"
CHECKOUT = "11bd71901bbe5b1630ceea73d27597364c9af683"
SETUP_UV = "d4b2f3b6ecc6e67c4457f6d3e41ec42d3d0fcb86"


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


def test_manual_execution_is_opt_in_and_permissions_are_read_only() -> None:
    text = workflow()
    assert text.startswith("name: Direct Chrome A/B Probe\n")
    assert "workflow_dispatch:" in text
    block = text.split("execute_authorized_probe:", 1)[1].split("permissions:", 1)[0]
    assert "required: true" in block
    assert "default: false" in block
    assert "type: boolean" in block
    assert "permissions:\n  contents: read" in text
    assert "actions: write" not in text
    assert "contents: write" not in text
    for trigger in ("push:", "pull_request:", "schedule:", "workflow_call:"):
        assert trigger not in text
    for forbidden in ("${{ secrets.", "git push", "gh release"):
        assert forbidden not in text


def test_offline_tests_are_the_unconditional_gate_for_live() -> None:
    offline = job("offline-tests")
    assert "runs-on: ubuntu-latest" in offline
    assert "needs:" not in offline
    assert "if:" not in offline
    assert (
        "uv run --extra dev pytest "
        "tests/profile_lab/test_direct_chrome_probe.py "
        "tests/profile_lab/test_direct_chrome_workflow.py -v"
    ) in offline
    for forbidden in (
        "--execute",
        "playwright",
        "websocket-client",
        "xvfb-run",
        "imagemagick",
        "tesseract",
    ):
        assert forbidden not in offline

    live = job("live-direct")
    assert "needs: [offline-tests]" in live
    assert "inputs.execute_authorized_probe == true" in live
    assert "always()" not in live


def test_live_is_ubuntu_only_xvfb_headed_protocol_ab_matrix() -> None:
    live = job("live-direct")
    assert "runs-on: ubuntu-latest" in live
    assert "windows-latest" not in live
    assert "fail-fast: false" in live
    assert "protocol: [turnstile, challenge_page]" in live
    install = step("live-direct", "Install browser and display dependencies")
    assert "sudo apt-get install -y xvfb" in install
    assert "imagemagick" in install
    assert "tesseract-ocr" in install
    assert "playwright==1.66.0" in install
    assert "websocket-client==1.9.0" in install
    assert "uv run playwright install --with-deps chromium" in install

    run = step("live-direct", "Run direct normal-Chrome A/B probe")
    assert 'xvfb-run -a -s "-screen 0 1280x1024x24"' in run
    assert "--execute" in run
    assert "--observation visual" in run
    assert "--observation cdp" not in run
    assert '--protocol "${{ matrix.protocol }}"' in run
    assert '--chrome "$CHROME_PATH"' in run
    for forbidden in (
        "--headless",
        "--enable-automation",
        "--proxy-server",
        "CaptureProxy",
        "remote-debugging",
        "DevToolsActivePort",
        "Runtime.evaluate",
        "connect_over_cdp",
    ):
        assert forbidden not in live


def test_playwright_only_resolves_the_installed_chromium_path() -> None:
    run = step("live-direct", "Run direct normal-Chrome A/B probe")
    assert "from playwright.sync_api import sync_playwright" in run
    assert "with sync_playwright() as playwright:" in run
    assert "print(playwright.chromium.executable_path)" in run
    assert '.launch(' not in run
    assert "connect_over_cdp" not in run
    assert run.index("CHROME_PATH=") < run.index("xvfb-run -a")


def test_probe_emits_only_sanitized_json_and_no_artifacts() -> None:
    text = workflow()
    run = step("live-direct", "Run direct normal-Chrome A/B probe")
    assert "2>/dev/null" in run
    for forbidden in (
        "upload-artifact",
        "download-artifact",
        "tee ",
        "2>&1",
        "GITHUB_STEP_SUMMARY",
        "cookie",
        "token",
        "body",
    ):
        assert forbidden not in text.lower()


def test_every_action_is_pinned_to_a_full_sha() -> None:
    text = workflow()
    uses = re.findall(r"uses:\s*([^\s@]+)@([^\s#]+)", text)
    assert uses
    assert all(re.fullmatch(r"[0-9a-f]{40}", revision) for _, revision in uses)
    assert f"actions/checkout@{CHECKOUT}" in text
    assert f"astral-sh/setup-uv@{SETUP_UV}" in text
