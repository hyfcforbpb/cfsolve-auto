"""Offline contracts for the stateful, local-fixture maintenance workflow."""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "maintenance.yml"
UPLOAD_ARTIFACT = "actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02"
DOWNLOAD_ARTIFACT = "actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093"


def _workflow() -> str:
    return WORKFLOW_PATH.read_text(encoding="utf-8")


def _named_step(workflow: str, name: str) -> str:
    match = re.search(
        rf"(?ms)^      - name: {re.escape(name)}\n.*?(?=^      - |\Z)",
        workflow,
    )
    assert match, f"Missing workflow step: {name}"
    return match.group(0)


def test_reproduce_and_classify_require_an_existing_local_fixture() -> None:
    """Passing a URL to the JSON fixture reader must be impossible at workflow level."""
    workflow = _workflow()

    assert "fixture_path:" in workflow
    assert "FIXTURE_PATH: ${{ inputs.fixture_path }}" in workflow
    assert "target_url" not in workflow
    assert "TARGET_URL" not in workflow

    validate = _named_step(workflow, "Validate maintenance configuration")
    assert '[ -z "$FIXTURE_PATH" ]' in validate
    assert '[ ! -f "$FIXTURE_PATH" ]' in validate
    assert 'echo "$FIXTURE_PATH"' not in validate

    cli = _named_step(workflow, "Run maintenance CLI")
    assert cli.count('--fixture "$FIXTURE_PATH"') == 2


def test_previous_store_is_restored_before_cli_and_uploaded_once() -> None:
    """Every run must build on the latest store instead of uploading a fresh empty one."""
    workflow = _workflow()

    assert re.search(r"(?m)^  actions: read$", workflow)
    assert re.search(r"(?m)^concurrency:\n  group: maintenance-store\n  cancel-in-progress: false$", workflow)

    history = _named_step(workflow, "Locate previous maintenance store")
    assert "id: store-history" in history
    assert "gh api --paginate --slurp" in history
    assert 'startswith("maintenance-store-v1-")' in history
    assert ".expired == false" in history
    assert "continue-on-error: true" not in history

    download = _named_step(workflow, "Download previous maintenance store")
    assert f"uses: {DOWNLOAD_ARTIFACT}" in download
    assert "run-id: ${{ steps.store-history.outputs.run_id }}" in download
    assert "name: ${{ steps.store-history.outputs.name }}" in download
    assert "github-token: ${{ secrets.GITHUB_TOKEN }}" in download
    assert "continue-on-error: true" not in download

    prepare = _named_step(workflow, "Prepare maintenance store")
    assert "if [ ! -f .maintenance-store ]" in prepare

    upload = _named_step(workflow, "Upload maintenance store")
    assert f"uses: {UPLOAD_ARTIFACT}" in upload
    assert "name: maintenance-store-v1-${{ github.run_id }}-${{ github.run_attempt }}" in upload
    assert "path: .maintenance-store" in upload
    assert "if-no-files-found: error" in upload
    assert "continue-on-error: true" not in upload
    assert workflow.count("actions/upload-artifact@") == 1

    step_names = [
        "Locate previous maintenance store",
        "Download previous maintenance store",
        "Prepare maintenance store",
        "Run maintenance CLI",
        "Upload maintenance store",
    ]
    positions = [workflow.index(f"- name: {name}") for name in step_names]
    assert positions == sorted(positions)
