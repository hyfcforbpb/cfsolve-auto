"""Executable CLI and workflow safety contracts for maintenance-only ProfileLab."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

from tools.profile_lab.cli import main
from tools.profile_lab.driver import BrowserObservation
from tools.profile_lab.native_capture import NativeCapabilityStatus

from test_runner import FakeDriver, FakeProxy

ROOT = Path(__file__).resolve().parents[2]
CHECKOUT = "11bd71901bbe5b1630ceea73d27597364c9af683"
SETUP_UV = "d4b2f3b6ecc6e67c4457f6d3e41ec42d3d0fcb86"


def registry_file(tmp_path: Path) -> Path:
    path = tmp_path / "registry.json"
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "targets": [
                    {
                        "id": "authorized-target",
                        "url": "https://example.test/challenge?secret=raw-query",
                        "authorization": {
                            "owner": "security@example.test",
                            "ticket": "AUTH-42",
                            "expires_at": "2099-01-01T00:00:00Z",
                        },
                        "challenge_type": "turnstile",
                        "acceptance_oracle": {
                            "kind": "cookie",
                            "name": "cf_clearance",
                            "secret": True,
                        },
                        "expected_egress": "203.0.113.10",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    return path


def test_cli_unknown_registry_id_is_rejected_without_native_import(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unknown ID must not fall back to the first authorized target."""
    registry = registry_file(tmp_path)
    monkeypatch.delitem(sys.modules, "cfsolve_auto_native", raising=False)

    exit_code = main(["capture", "--target", "unknown", "--registry", str(registry)])

    output = json.loads(capsys.readouterr().out)
    assert exit_code == 2
    assert output["status"] == "REJECTED"
    assert output["target"] == "unknown"
    assert "reason" in output
    assert "cfsolve_auto_native" not in sys.modules


def test_cli_rejected_target_cannot_echo_url_credentials(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """An invalid target argument must not reflect credentials or query secrets."""
    registry = registry_file(tmp_path)
    unsafe = "https://user:password@example.test/path?token=secret"

    exit_code = main(["capture", "--target", unsafe, "--registry", str(registry)])

    captured = capsys.readouterr()
    assert exit_code == 2
    assert json.loads(captured.out)["target"] == "example.test"
    assert "password" not in captured.out
    assert "secret" not in captured.out


def test_cli_authorized_target_defaults_to_not_run_without_browser_factory(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A native installation or registry entry must never opt in to a browser."""
    registry = registry_file(tmp_path)

    def unexpected_factory(**options: object) -> None:
        raise AssertionError("default capture must not construct a browser driver")

    monkeypatch.setattr("tools.profile_lab.cli.create_playwright_driver", unexpected_factory)
    exit_code = main(
        ["capture", "--target", "authorized-target", "--registry", str(registry)]
    )

    captured = capsys.readouterr()
    output = json.loads(captured.out)
    assert exit_code == 4
    assert output["status"] == NativeCapabilityStatus.NOT_RUN.value
    assert output["target"] == "authorized-target"
    assert "profile" not in output
    assert "answers" not in output
    for sensitive in ("cf_clearance", "raw-query", "AUTH-42", "security@example.test"):
        assert sensitive not in captured.out
        assert sensitive not in captured.err


def live_arguments(registry: Path, output: Path, profile: str = "chrome_capture_160") -> list[str]:
    return [
        "capture", "--live", "--target", "authorized-target", "--registry", str(registry),
        "--output", str(output), "--base-profile", profile,
    ]


def test_cli_live_constructs_injected_driver_and_writes_only_pass_artifacts(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Live mode must use the real runner with the injected browser, not a native placeholder."""
    registry = registry_file(tmp_path)
    output = tmp_path / "candidate"
    driver = FakeDriver(
        [BrowserObservation(
            http_status=200,
            challenge_observed=True,
            challenge_type="turnstile",
            artifacts={"capture-summary.json": b'{"status": 200}'},
        )],
        proxy=FakeProxy(),
    )
    factory_options: list[dict[str, object]] = []

    def factory(**options: object) -> FakeDriver:
        factory_options.append(options)
        return driver

    monkeypatch.setattr("tools.profile_lab.cli.create_playwright_driver", factory)
    monkeypatch.setattr(
        "tools.profile_lab.cli.create_native_capture_proxy",
        lambda *args, **options: driver.proxy,
    )
    exit_code = main(live_arguments(registry, output))

    captured = capsys.readouterr()
    result = json.loads(captured.out)
    manifest = json.loads((output / "capture-manifest.json").read_text(encoding="utf-8"))
    assert exit_code == 0
    assert result["status"] == "CAPTURED"
    assert result["target"] == "authorized-target"
    assert factory_options == [{}]
    assert driver.started and driver.closed and driver.proxy.closed
    assert manifest["profile"]["base_profile"] == "chrome_capture_160"
    assert manifest["capture"]["oracle_result"] == "PASS"
    assert (output / "capture-summary.json").read_bytes() == b'{"status": 200}'
    assert set(output.iterdir()) == {
        output / "capture-manifest.json", output / "capture-summary.json"
    }
    artifact_text = "\n".join(
        path.read_text(encoding="utf-8") for path in output.iterdir() if path.is_file()
    )
    for sensitive in ("cf_clearance", "raw-query", "AUTH-42", "security@example.test"):
        assert sensitive not in captured.out
        assert sensitive not in captured.err
        assert sensitive not in artifact_text


def test_cli_validate_emits_native_evidence_without_candidate_secrets(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Native validation consumes candidate JSON and emits allowlisted evidence."""
    registry = registry_file(tmp_path)
    candidate = tmp_path / "candidate"
    candidate.mkdir()
    (candidate / "profile.json").write_text('{"engine":"chromium"}', encoding="utf-8")
    (candidate / "answers.json").write_text('{"reference":"current"}', encoding="utf-8")
    (candidate / "capture-manifest.json").write_text(
        '{"capture_id":"capture-1","target":{"id":"authorized-target"}}', encoding="utf-8"
    )
    output = tmp_path / "native-evidence.json"
    monkeypatch.setattr(
        "tools.profile_lab.cli.NativeCapture.validate_acceptance",
        lambda target, *, profile, answers, capture_id, profile_sha256, answers_sha256, manifest_sha256: {
            "target_id": target.id,
            "capture_id": capture_id,
            "profile_sha256": profile_sha256,
            "answers_sha256": answers_sha256,
            "manifest_sha256": manifest_sha256,
            "native_acceptance": "PASS",
            "negative_control": "PASS",
            "protocol_matrix": {"turnstile": "PASS"},
        },
    )

    exit_code = main([
        "validate", "--target", "authorized-target", "--registry", str(registry),
        "--candidate", str(candidate), "--output", str(output),
    ])

    captured = capsys.readouterr()
    assert exit_code == 0
    assert json.loads(captured.out)["status"] == "PASS"
    evidence = json.loads(output.read_text(encoding="utf-8"))
    assert evidence["native_acceptance"] == "PASS"
    assert evidence["manifest_sha256"] == hashlib.sha256(
        (candidate / "capture-manifest.json").read_bytes()
    ).hexdigest()
    for sensitive in ("cf_clearance", "raw-query", "AUTH-42", "security@example.test"):
        assert sensitive not in captured.out
        assert sensitive not in output.read_text(encoding="utf-8")


def test_cli_live_oracle_failure_writes_no_manifest_or_artifacts(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """An oracle failure must not leave a candidate manifest or partial artifact directory."""
    registry = registry_file(tmp_path)
    output = tmp_path / "candidate"
    driver = FakeDriver(
        [BrowserObservation(
            http_status=200,
            challenge_observed=False,
            challenge_type=None,
            artifacts={"capture-summary.json": b"not validated"},
        )],
        proxy=FakeProxy(),
    )
    monkeypatch.setattr("tools.profile_lab.cli.create_playwright_driver", lambda **options: driver)
    monkeypatch.setattr(
        "tools.profile_lab.cli.create_native_capture_proxy",
        lambda *args, **options: driver.proxy,
    )

    exit_code = main(live_arguments(registry, output))

    captured = capsys.readouterr()
    assert exit_code == 1
    assert json.loads(captured.out)["status"] == "FAILED"
    assert not output.exists()
    assert driver.closed and driver.proxy.closed
    for sensitive in ("cf_clearance", "raw-query", "AUTH-42", "security@example.test"):
        assert sensitive not in captured.out
        assert sensitive not in captured.err


def test_cli_live_driver_construction_failure_is_sanitized_and_writes_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Optional browser setup errors must fail closed without leaking their details."""
    registry = registry_file(tmp_path)
    output = tmp_path / "candidate"

    def unavailable(**options: object) -> None:
        raise RuntimeError("cf_clearance AUTH-42 raw-query")

    monkeypatch.setattr("tools.profile_lab.cli.create_playwright_driver", unavailable)
    monkeypatch.setattr(
        "tools.profile_lab.cli.create_native_capture_proxy",
        lambda *args, **options: FakeProxy(),
    )
    exit_code = main(live_arguments(registry, output))

    captured = capsys.readouterr()
    assert exit_code == 1
    assert json.loads(captured.out)["status"] == "FAILED"
    assert not output.exists()
    for sensitive in ("cf_clearance", "raw-query", "AUTH-42", "security@example.test"):
        assert sensitive not in captured.out
        assert sensitive not in captured.err


def test_cli_module_entrypoint_uses_tools_package(tmp_path: Path) -> None:
    """The specified python -m profile_lab command must work from the lab directory."""
    registry = registry_file(tmp_path)
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT)

    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "profile_lab",
            "capture",
            "--target",
            "authorized-target",
            "--registry",
            str(registry),
        ],
        cwd=ROOT / "tools",
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert completed.returncode == 4
    assert json.loads(completed.stdout)["status"] == "NOT_RUN"
    assert completed.stderr == ""


@pytest.mark.parametrize("dependency_file", ["pyproject.toml", "bindings/python/pyproject.toml"])
def test_production_dependencies_exclude_browser_and_profile_lab(
    dependency_file: str,
) -> None:
    """Adding Playwright or ProfileLab to production dependencies must fail."""
    document = tomllib.loads((ROOT / dependency_file).read_text(encoding="utf-8"))
    dependencies = document["project"].get("dependencies", [])
    names = {
        dependency.split(";", 1)[0].split("=", 1)[0].split("<", 1)[0].split(">", 1)[0].strip().lower()
        for dependency in dependencies
    }
    assert not {"playwright", "profile-lab", "profile_lab"} & names


def test_production_package_does_not_import_browser_or_profile_lab() -> None:
    """A production browser/ProfileLab import must violate the package boundary."""
    import ast

    for source in (ROOT / "python" / "cfsolve_auto").rglob("*.py"):
        tree = ast.parse(source.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            else:
                continue
            assert all(
                not name.startswith(("playwright", "profile_lab", "tools.profile_lab"))
                for name in names
            ), source


def workflow() -> str:
    return (ROOT / ".github" / "workflows" / "profile-lab.yml").read_text(encoding="utf-8")


def test_workflow_uses_verified_full_action_shas() -> None:
    """Changing either verified Action pin must fail the supply-chain contract."""
    text = workflow()
    assert f"actions/checkout@{CHECKOUT}" in text
    assert f"astral-sh/setup-uv@{SETUP_UV}" in text


def workflow_job(name: str) -> str:
    """Return one job's source so browser installs cannot leak between jobs."""
    import re

    match = re.search(rf"^  {re.escape(name)}:\n(.*?)(?=^  [a-z][a-z-]*:|\Z)", workflow(), re.MULTILINE | re.DOTALL)
    assert match is not None, name
    return match.group(1)


REGISTRY_PREFLIGHT = "Validate authorized registry configuration"


def workflow_python_step(job_name: str, step_name: str) -> str:
    """Extract an embedded Python preflight so its behavior runs offline."""
    import re

    step = re.search(
        rf"^      - name: {re.escape(step_name)}\n(.*?)(?=^      - |\Z)",
        workflow_job(job_name),
        re.MULTILINE | re.DOTALL,
    )
    assert step is not None, (job_name, step_name)
    heredoc = re.search(
        r"^          uv run python - <<'PY'\n(.*?)^          PY$",
        step.group(1),
        re.MULTILINE | re.DOTALL,
    )
    assert heredoc is not None, (job_name, step_name)
    return "\n".join(
        line[10:] if line.startswith(" " * 10) else line
        for line in heredoc.group(1).splitlines()
    )


def native_registry_file(tmp_path: Path, challenge_type: str = "challenge") -> Path:
    path = registry_file(tmp_path)
    document = json.loads(path.read_text(encoding="utf-8"))
    target = document["targets"][0]
    target["challenge_type"] = challenge_type
    target["expected_egress"] = "203.0.113.10"
    target["egress_observation_url"] = "https://example.test/egress"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def run_registry_preflight(
    job_name: str,
    registry: Path,
    tmp_path: Path,
) -> subprocess.CompletedProcess[str]:
    environment = dict(os.environ)
    environment.update(
        PROFILE_LAB_REGISTRY=registry.name,
        PROFILE_LAB_TARGET="authorized-target",
        GITHUB_ENV=str(tmp_path / "github-env"),
    )
    (tmp_path / "github-env").write_text("", encoding="utf-8")
    return subprocess.run(
        [sys.executable, "-c", workflow_python_step(job_name, REGISTRY_PREFLIGHT)],
        cwd=registry.parent,
        env=environment,
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.parametrize("job_name", ["authorized-capture", "native-acceptance"])
def test_windows_preflight_canonicalizes_registry_before_tools_subdirectory(
    job_name: str, tmp_path: Path
) -> None:
    """A relative repository-root registry must survive later tools/ working directories."""
    registry = native_registry_file(tmp_path)

    result = run_registry_preflight(job_name, registry, tmp_path)

    assert result.returncode == 0, result.stderr
    assert (tmp_path / "github-env").read_text(encoding="utf-8").splitlines() == [
        f"PROFILE_LAB_REGISTRY={registry.resolve()}"
    ]
    job = workflow_job(job_name)
    assert job.index(f"- name: {REGISTRY_PREFLIGHT}") < job.index(
        "- name: Install native build prerequisites"
    )
    assert job.count("PROFILE_LAB_REGISTRY: ${{ vars.PROFILE_LAB_REGISTRY }}") == 1


@pytest.mark.parametrize("job_name", ["authorized-capture", "native-acceptance"])
@pytest.mark.parametrize("challenge_type", ["turnstile", "jsl", "interstitial"])
def test_windows_preflight_rejects_known_inconclusive_native_acceptance(
    job_name: str, challenge_type: str, tmp_path: Path
) -> None:
    """Unsupported target protocols must fail before capture, not emit INCONCLUSIVE evidence."""
    registry = native_registry_file(tmp_path, challenge_type)

    result = run_registry_preflight(job_name, registry, tmp_path)

    assert result.returncode != 0
    message = (result.stdout + result.stderr).lower()
    assert "native acceptance" in message
    assert "inconclusive" in message
    assert (tmp_path / "github-env").read_text(encoding="utf-8") == ""


def test_workflow_runs_offline_lab_tests_without_browser_install() -> None:
    """Offline tests must remain reproducible without downloading a browser."""
    job = workflow_job("offline-tests")
    assert "uv run --extra dev pytest tests/profile_lab tests/test_release_gate.py -v" in job
    assert "uv run pytest -v" not in job
    assert "playwright" not in job.lower()


def test_authorized_capture_explicitly_installs_maintenance_browser() -> None:
    """Only the authorized capture job may install Playwright and Chromium."""
    job = workflow_job("authorized-capture")
    assert "uv pip install --python .venv/Scripts/python.exe playwright==1.66.0" in job
    assert "uv run playwright install chromium" in job
    assert "playwright" not in workflow_job("offline-tests").lower()


def test_root_development_dependencies_include_jsonschema() -> None:
    """Fresh GitHub uv environments must install the schema library tests import."""
    root = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    dev = root["project"]["optional-dependencies"]["dev"]
    assert any(dependency.lower().startswith("jsonschema") for dependency in dev)
    lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    packages = {package["name"]: package for package in lock["package"]}
    assert "jsonschema" in packages
    root_lock = packages["cfsolve-auto"]
    assert any(item["name"] == "jsonschema" for item in root_lock["optional-dependencies"]["dev"])


def test_workflow_live_capture_requires_explicit_authorized_configuration() -> None:
    """Live capture must be disabled unless both registry and target are explicitly configured."""
    text = workflow()
    assert "workflow_dispatch:" in text
    assert "PROFILE_LAB_REGISTRY" in text
    assert "PROFILE_LAB_TARGET" in text
    assert "vars.PROFILE_LAB_REGISTRY" in text
    assert "vars.PROFILE_LAB_TARGET" in text
    assert "profile_lab capture --live --target" in text
    assert "--registry" in text


def test_workflow_has_required_aggregate_result_gate() -> None:
    """Skipped, failed, or cancelled prerequisites must not produce a green aggregate."""
    text = workflow()
    assert "profile-lab-gate:" in text
    assert "if: always()" in text
    assert "needs.offline-tests.result" in text
    assert "needs.authorized-capture.result" in text
    for result in ("success", "skipped"):
        assert result in text


def test_workflow_separates_candidate_capture_from_stable_publication() -> None:
    """A browser capture must never directly replace the stable profile."""
    text = workflow()
    assert "--live" in text
    assert "release_gate" in text
    assert "candidate" in text
    assert "stable" in text
    assert "actions/upload-artifact@" in text
    assert "git push" not in text
    assert "gh release" not in text
    assert "pypa/gh-action-pypi-publish" not in text


def test_workflow_requires_native_acceptance_before_any_promotion() -> None:
    """Capture alone is insufficient; native acceptance and negative controls are required."""
    text = workflow()
    assert "native-acceptance" in text
    assert "NEGATIVE_CONTROL" in text
    assert "required_protocols" in text
    assert "promote" in text
    assert "rollback" in text


def test_workflow_reruns_use_unique_artifacts_and_restore_exact_names() -> None:
    """Artifact v4 immutability must not break a rerun of the same run ID."""
    text = workflow()
    for prefix in ("candidate-capture", "candidate-validation", "profile-release-state"):
        assert f"{prefix}-${{{{ github.run_id }}}}-${{{{ github.run_attempt }}}}" in text
    assert "artifact_name=$artifact_name" in text
    assert "steps.stable-history.outputs.artifact_name" in text
    assert 'startswith("candidate-capture-" + env.RUN_ID + "-")' in text
    assert 'startswith("candidate-validation-" + env.RUN_ID + "-")' in text
    assert "steps.candidate-capture-artifact.outputs.artifact_name" in text
    assert "steps.candidate-artifacts.outputs.validation_name" in text
    assert "steps.candidate-artifacts.outputs.capture_name" in text
    assert "profile-release-state-${{ steps.stable-history.outputs.run_id }}" not in text


def test_workflow_restores_cross_run_stable_assets_and_preserves_exact_candidate() -> None:
    """Stable state must include actual artifacts, not only an empty JSON filename."""
    text = workflow()
    assert "actions: read" in text
    assert "gh api" in text
    assert "workflow_run.id" in text
    assert "run-id:" in text
    assert "stable/stable-candidate" in text
    assert "stable/stable-validation.json" in text
    assert "stable/previous-candidate" in text
    assert "stable/previous-validation.json" in text
    assert '("capture-manifest.json", "manifest_sha256")' in text
    assert "Previous candidate artifact digest mismatch" in text
    assert "--on-failure rollback" not in text
    assert "rollback_stable" in text
    assert "concurrency:" in text
