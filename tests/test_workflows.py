"""Offline contracts for GitHub workflows and the ProfileLab manifest.

Workflow assertions intentionally use only the standard library so the same
tests run in the project's declared development environment without a YAML
parser dependency.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
PYTHON_VERSIONS = ["3.10", "3.11", "3.12", "3.13"]
SETUP_PYTHON = "actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065"


def _workflow_text(name: str) -> str:
    return (REPO_ROOT / ".github" / "workflows" / name).read_text(encoding="utf-8")


def _job_text(workflow: str, job_name: str) -> str:
    """Return one job block from the repository's consistently indented YAML."""
    match = re.search(rf"(?ms)^  {re.escape(job_name)}:\n(.*?)(?=^  \S|\Z)", workflow)
    assert match, f"Missing workflow job: {job_name}"
    return match.group(1)


def _step_blocks(job: str) -> list[str]:
    return re.split(r"(?m)^      - ", job)[1:]


def _step_with(job: str, text: str) -> str:
    return next(step for step in _step_blocks(job) if text in step)


# ---------------------------------------------------------------------------
# CI workflow tests
# ---------------------------------------------------------------------------


def test_ci_workflow_exists() -> None:
    """CI workflow file must exist."""
    assert (REPO_ROOT / ".github" / "workflows" / "ci.yml").is_file()


def test_ci_token_is_read_only() -> None:
    """CI must not inherit a repository's potentially write-capable default token."""
    workflow = _workflow_text("ci.yml")
    assert re.search(r"(?m)^permissions:\n  contents: read$", workflow)


def test_ci_has_aggregate_gate() -> None:
    """CI must retain its aggregate required gate and all job dependencies."""
    gate = _job_text(_workflow_text("ci.yml"), "ci-gate")
    assert "needs: [python-tests, clippy, cargo-tests]" in gate
    assert "if: always()" in gate


def test_ci_aggregate_gate_checks_results() -> None:
    """The aggregate gate must explicitly check every dependency result."""
    gate = _job_text(_workflow_text("ci.yml"), "ci-gate")
    for job_name in ("python-tests", "clippy", "cargo-tests"):
        assert f'needs.{job_name}.result' in gate


# Verified full-SHA commits for GitHub Actions (confirmed via GitHub API).
_VERIFIED_ACTION_SHAS: dict[str, str] = {
    "actions/checkout": "11bd71901bbe5b1630ceea73d27597364c9af683",
    "actions/setup-python": "a26af69be951a213d495a4c3e4e4022e16d87065",
    "actions/upload-artifact": "ea165f8d65b6e75b540449e92b4886f43607fa02",
    "actions/download-artifact": "d3f86a106a0bac45b974a628896c90dbdf5c8093",
    "astral-sh/setup-uv": "d4b2f3b6ecc6e67c4457f6d3e41ec42d3d0fcb86",
    "Swatinem/rust-cache": "9d47c6ad4b02e050fd481d890b2ea34778fd09d6",
    "PyO3/maturin-action": "e83996d129638aa358a18fbd1dfb82f0b0fb5d3b",
    "pypa/gh-action-pypi-publish": "7245906fb61fa33a13554f9d5fb856fe61758086",
}


def _assert_actions_pinned(content: str, source: str) -> None:
    """Assert all uses: lines are pinned to verified full SHAs."""
    uses_pattern = re.compile(r"uses:\s*(\S+)@(\S+)")
    for match in uses_pattern.finditer(content):
        action = match.group(1)
        ref = match.group(2)
        assert re.fullmatch(r"[0-9a-f]{40}", ref), (
            f"{source}: Action {action} is not pinned to a full SHA: @{ref}"
        )
        expected = _VERIFIED_ACTION_SHAS.get(action)
        if expected is not None:
            assert ref == expected, (
                f"{source}: Action {action} pinned to unverified SHA @{ref}; "
                f"expected verified commit @{expected}"
            )


def test_ci_actions_pinned_to_full_sha() -> None:
    """All GitHub Actions in CI must be pinned to verified full 40-character SHAs."""
    _assert_actions_pinned(_workflow_text("ci.yml"), "ci.yml")


def test_ci_runs_python_tests() -> None:
    """CI must run the Python test suite."""
    assert "pytest" in _workflow_text("ci.yml")


def test_ci_runs_cargo_tests() -> None:
    """CI must run cargo tests for the imported Rust code."""
    assert "cargo test" in _workflow_text("ci.yml")


def test_ci_is_reusable_and_checks_the_published_binding_crate() -> None:
    """Release must be able to reuse CI, including the separate binding lockfile."""
    workflow = _workflow_text("ci.yml")
    assert "workflow_call:" in workflow
    assert "cargo clippy --manifest-path bindings/python/Cargo.toml --lib --locked" in workflow
    assert "cargo test --manifest-path bindings/python/Cargo.toml --lib --locked" in workflow


def test_native_windows_tasks_also_check_the_published_binding_crate() -> None:
    """Local native gates must cover the same binding crate as Maturin builds."""
    script = (REPO_ROOT / "scripts" / "native-windows.ps1").read_text(encoding="utf-8")
    assert "test --manifest-path bindings/python/Cargo.toml --lib --locked" in script
    assert "clippy --manifest-path bindings/python/Cargo.toml --lib --locked" in script


def test_ci_python_matrix_uses_explicit_interpreter_and_dev_dependencies() -> None:
    """Fresh runners must test every supported Python with declared dev extras."""
    job = _job_text(_workflow_text("ci.yml"), "python-tests")
    matrix = re.search(r"(?ms)^    strategy:\n.*?^      matrix:\n(.*?)(?=^    \S)", job)
    assert matrix, "CI Python job has no test matrix"
    assert re.search(r"(?m)^        python-version: \[\"3\.10\", \"3\.11\", \"3\.12\", \"3\.13\"\]$", matrix.group(1))
    setup = _step_with(job, "actions/setup-python@")
    assert f"uses: {SETUP_PYTHON}" in setup
    assert "id: setup-python" in setup
    assert 'python-version: "${{ matrix.python-version }}"' in setup
    assert (
        'uv run --extra dev --python "${{ steps.setup-python.outputs.python-path }}" pytest -v'
        in job
    ), "CI must pass setup-python's absolute interpreter to uv and install dev extras"


@pytest.mark.parametrize("job_name", ["clippy", "cargo-tests"])
def test_ci_rust_jobs_install_native_prerequisites(job_name: str) -> None:
    """Rust build scripts need CMake and Clang/libclang on clean Ubuntu runners."""
    job = _job_text(_workflow_text("ci.yml"), job_name)
    install = _step_with(job, "apt-get install")
    assert "apt-get update" in install
    for package in ("cmake", "clang", "libclang-dev"):
        assert package in install


# ---------------------------------------------------------------------------
# Maintenance workflow tests
# ---------------------------------------------------------------------------


def test_maintenance_workflow_exists() -> None:
    """Maintenance workflow file must exist."""
    assert (REPO_ROOT / ".github" / "workflows" / "maintenance.yml").is_file()


def test_maintenance_calls_shared_cli() -> None:
    """Maintenance workflow must invoke the shared maintenance CLI."""
    content = _workflow_text("maintenance.yml")
    assert "cfsolve_auto.maintenance" in content or "cfsolve_auto/maintenance" in content


def test_maintenance_requires_explicit_target() -> None:
    """Maintenance workflow must require explicit authorized target configuration."""
    assert "workflow_dispatch" in _workflow_text("maintenance.yml")


def test_maintenance_actions_pinned_to_full_sha() -> None:
    """All GitHub Actions in maintenance must be pinned to verified full SHAs."""
    _assert_actions_pinned(_workflow_text("maintenance.yml"), "maintenance.yml")


def test_maintenance_does_not_echo_full_target_url() -> None:
    """Maintenance workflow must not echo the full TARGET_URL value."""
    content = _workflow_text("maintenance.yml")
    assert 'echo "Target: $TARGET_URL"' not in content
    assert "REDACTED_HOST" in content or "redacted" in content.lower() or "hostname" in content.lower()


# ---------------------------------------------------------------------------
# Release workflow tests
# ---------------------------------------------------------------------------


def test_release_workflow_exists() -> None:
    """Release workflow file must exist."""
    assert (REPO_ROOT / ".github" / "workflows" / "release.yml").is_file()


def test_release_publish_requires_verified_wheels_and_explicit_environment() -> None:
    """A tag or manual run must not publish unverified artifacts by default."""
    workflow = _workflow_text("release.yml")
    publish = _job_text(workflow, "publish")
    assert "environment: production" in publish
    assert "needs: [build-wheels, verify-wheels]" in publish
    verify = _job_text(workflow, "verify-wheels")
    assert "needs: [build-wheels]" in verify
    assert "pip install" in verify
    assert "verify_wheel.py" in verify


def test_manual_release_verification_cannot_publish_to_pypi() -> None:
    """Manual matrix verification must never enter the publication job."""
    workflow = _workflow_text("release.yml")
    assert "workflow_dispatch:" in workflow
    publish = _job_text(workflow, "publish")
    assert "if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')" in publish


def test_wheel_metadata_declares_high_level_runtime_dependencies() -> None:
    """A normal wheel install must include dependencies required by cfsolve_auto."""
    text = (REPO_ROOT / "bindings" / "python" / "pyproject.toml").read_text(encoding="utf-8")
    assert re.search(r'(?m)^dependencies = \["cryptography"\]$', text)


def test_release_verifies_installed_wheel_outside_source_tree() -> None:
    """Source conftest.py must not be able to shadow the installed wheel."""
    job = _job_text(_workflow_text("release.yml"), "verify-wheels")
    assert "python -m pip install dist/*.whl" in job
    assert "--no-deps" not in job
    assert "cd \"$RUNNER_TEMP/cfsolve-wheel-verification\"" in job
    assert "python \"$GITHUB_WORKSPACE/scripts/verify_wheel.py\"" in job
    assert 'os: ["ubuntu-latest", "windows-latest", "macos-15"]' in job
    script = (REPO_ROOT / "scripts" / "verify_wheel.py").read_text(encoding="utf-8")
    assert '"cfsolve_auto.bundle"' in script
    assert '"cfsolve_auto_native._native"' in script
    assert '"safari-26-ios-jsd-webkit27-2-headless-experimental"' in script


def test_release_requires_full_ci_and_a_mainline_versioned_tag() -> None:
    """Tag publication must reuse CI and prove mainline ancestry and version match."""
    workflow = _workflow_text("release.yml")
    assert re.search(r"(?m)^  ci:\n    uses: \./\.github/workflows/ci\.yml$", workflow)
    build = _job_text(workflow, "build-wheels")
    assert "needs: [ci]" in build
    assert "git merge-base --is-ancestor" in build
    assert "GITHUB_REF_NAME" in build
    assert "bindings/python/pyproject.toml" in build


def test_release_actions_pinned_to_full_sha() -> None:
    """All GitHub Actions in release.yml must be pinned to verified full SHAs."""
    _assert_actions_pinned(_workflow_text("release.yml"), "release.yml")


def test_release_builds_every_os_and_python_with_unique_artifacts() -> None:
    """Every OS/Python wheel must have a collision-free artifact name."""
    workflow = _workflow_text("release.yml")
    job = _job_text(workflow, "build-wheels")
    assert "runs-on: ${{ matrix.os }}" in job
    assert re.search(
        r'(?m)^        os: \["ubuntu-latest", "windows-latest", "macos-15"\]$', job
    )
    assert re.search(
        r'(?m)^        python-version: \["3\.10", "3\.11", "3\.12", "3\.13"\]$', job
    )
    upload = _step_with(job, "actions/upload-artifact@")
    assert "name: wheels-${{ matrix.os }}-${{ matrix.python-version }}" in upload
    assert "needs: [build-wheels, verify-wheels]" in _job_text(workflow, "publish")


def test_release_setup_python_uses_verified_sha_and_matrix_version() -> None:
    """Host builds must select the matrix interpreter through setup-python."""
    job = _job_text(_workflow_text("release.yml"), "build-wheels")
    setup = _step_with(job, "actions/setup-python@")
    assert f"uses: {SETUP_PYTHON}" in setup
    assert "id: setup-python" in setup
    assert 'python-version: "${{ matrix.python-version }}"' in setup


def test_release_linux_and_host_maturin_steps_are_isolated() -> None:
    """Linux container interpreter names must never leak into host builds."""
    job = _job_text(_workflow_text("release.yml"), "build-wheels")
    maturin = [step for step in _step_blocks(job) if "PyO3/maturin-action@" in step]
    assert len(maturin) == 2
    linux = next(step for step in maturin if "if: matrix.os == 'ubuntu-latest'" in step)
    host = next(step for step in maturin if "if: matrix.os != 'ubuntu-latest'" in step)
    assert 'manylinux: "2_28"' in linux
    assert "-i python${{ matrix.python-version }}" in linux
    assert "manylinux:" not in host
    assert '-i "${{ steps.setup-python.outputs.python-path }}"' in host
    assert "python${{ matrix.python-version }}" not in host
    assert "before-script-linux:" not in host


def test_release_host_build_uses_native_architecture() -> None:
    """ARM64 macOS must not cross-compile against its ARM setup-python interpreter."""
    job = _job_text(_workflow_text("release.yml"), "build-wheels")
    linux = next(
        step for step in _step_blocks(job)
        if "PyO3/maturin-action@" in step and "if: matrix.os == 'ubuntu-latest'" in step
    )
    host = next(
        step for step in _step_blocks(job)
        if "PyO3/maturin-action@" in step and "if: matrix.os != 'ubuntu-latest'" in step
    )
    assert re.search(r"(?m)^          target: x86_64$", linux)
    assert not re.search(r"(?m)^          target:", host), (
        "Host Maturin must auto-detect the native runner architecture"
    )


def test_release_maturin_builds_are_reproducible() -> None:
    """Both wheel paths must use locked dependencies and the repository Rust channel."""
    job = _job_text(_workflow_text("release.yml"), "build-wheels")
    maturin = [step for step in _step_blocks(job) if "PyO3/maturin-action@" in step]
    assert len(maturin) == 2
    for step in maturin:
        args = re.search(r"(?m)^          args: (.*)$", step)
        assert args and "--locked" in args.group(1)
        assert 'rust-toolchain: "1.98.0"' in step


def test_release_linux_prerequisites_stay_inside_container() -> None:
    """The pinned Maturin action accepts Linux setup only as before-script-linux."""
    job = _job_text(_workflow_text("release.yml"), "build-wheels")
    linux = next(
        step for step in _step_blocks(job)
        if "PyO3/maturin-action@" in step and "if: matrix.os == 'ubuntu-latest'" in step
    )
    script = re.search(r"(?ms)^          before-script-linux: \|\n(.*)", linux)
    assert script
    assert "dnf install -y" in script.group(1)
    assert "cmake" in script.group(1) and "clang" in script.group(1)
    assert "clang-devel" in script.group(1)
    assert "libclang-devel" not in script.group(1)
    assert "steps.setup-python.outputs.python-path" not in script.group(1)


@pytest.mark.parametrize(
    ("os_name", "expected_commands"),
    [
        ("windows-latest", ("choco install llvm", "choco install cmake")),
        ("macos-15", ("brew install llvm", "brew install cmake")),
    ],
)
def test_release_host_prerequisites_set_libclang(
    os_name: str, expected_commands: tuple[str, ...]
) -> None:
    """Windows/macOS install their own LLVM/CMake and expose libclang to bindgen."""
    job = _job_text(_workflow_text("release.yml"), "build-wheels")
    step = next(
        step for step in _step_blocks(job)
        if f"if: matrix.os == '{os_name}'" in step and "run: |" in step
    )
    for command in expected_commands:
        assert command in step
    assert "LIBCLANG_PATH" in step
    assert "GITHUB_ENV" in step
    assert "GITHUB_PATH" in step
    if os_name == "windows-latest":
        assert "Get-Command cmake" in step
        assert "Get-Command clang" in step
    else:
        assert "command -v cmake" in step
        assert "command -v clang" in step


def test_release_does_not_invent_maturin_prerequisite_inputs() -> None:
    """Only the pinned action's supported Linux setup hook may install prerequisites."""
    job = _job_text(_workflow_text("release.yml"), "build-wheels")
    supported = {"target", "manylinux", "command", "args", "before-script-linux", "rust-toolchain"}
    for step in _step_blocks(job):
        if "PyO3/maturin-action@" not in step:
            continue
        inputs = re.findall(r"(?m)^          ([a-z][a-z0-9-]*):", step)
        assert set(inputs) <= supported, f"Unsupported Maturin inputs: {set(inputs) - supported}"


# ---------------------------------------------------------------------------
# ProfileLab tests
# ---------------------------------------------------------------------------


def test_profile_lab_directory_exists() -> None:
    """tools/profile-lab/ must exist."""
    assert (REPO_ROOT / "tools" / "profile-lab").is_dir()


def test_profile_lab_has_readme() -> None:
    """tools/profile-lab/README.md must exist."""
    assert (REPO_ROOT / "tools" / "profile-lab" / "README.md").is_file()


def test_profile_lab_has_manifest_schema() -> None:
    """tools/profile-lab/manifest_schema.json must exist and be valid JSON."""
    schema = REPO_ROOT / "tools" / "profile-lab" / "manifest_schema.json"
    data = json.loads(schema.read_text(encoding="utf-8"))
    assert isinstance(data, dict), "manifest schema is not a JSON object"


def test_profile_lab_not_in_production_dependencies() -> None:
    """ProfileLab must not appear in production dependencies."""
    content = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "profile-lab" not in content.lower() and "profile_lab" not in content.lower()
    assert "playwright" not in content.lower()
    assert "selenium" not in content.lower()


def test_profile_lab_readme_says_unvalidated() -> None:
    """ProfileLab README must state it is not yet implemented/validated."""
    content = (REPO_ROOT / "tools" / "profile-lab" / "README.md").read_text(encoding="utf-8").lower()
    assert "not" in content and (
        "implemented" in content or "validated" in content or "unvalidated" in content
    )
