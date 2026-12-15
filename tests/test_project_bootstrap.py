"""Bootstrap tests for the repository, upstream snapshot, and Python scaffold.

These tests pin the source-and-test baseline that every later cfsolve-auto
task builds on:

* ``upstream.lock`` records the exact upstream source URL and commit.
* The upstream native source tree is present in the repository root.
* The design ``README.md`` for cfsolve-auto is preserved (not overwritten by
  the upstream README).
* The ``python/cfsolve_auto`` package exists and contains no browser imports.
"""

from __future__ import annotations

import re
from pathlib import Path

EXPECTED_SOURCE = "https://github.com/iqbalmh18/cfsolve-python"

# Browser-related modules that production Python code must never import or
# start. The native engine owns all browser interaction.
BROWSER_IMPORT_PATTERN = re.compile(
    r"^\s*(?:import|from)\s+"
    r"(?:playwright|selenium|pyppeteer|splinter|helium|browser_use|nodriver)\b",
    re.IGNORECASE | re.MULTILINE,
)


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def test_upstream_lock_records_source_and_commit(repo_root: Path) -> None:
    lock_path = repo_root / "upstream.lock"
    assert lock_path.is_file(), "upstream.lock is missing"

    content = _read(lock_path)
    assert f'source = "{EXPECTED_SOURCE}"' in content, (
        "upstream.lock must record the exact upstream source URL"
    )

    commit_match = re.search(r'^commit\s*=\s*"([0-9a-f]{40})"', content, re.MULTILINE)
    assert commit_match is not None, (
        "upstream.lock must record a 40-character lowercase hex commit"
    )


def test_upstream_lock_records_tree_sha256(repo_root: Path) -> None:
    content = _read(repo_root / "upstream.lock")
    sha_match = re.search(r'^sha256\s*=\s*"([0-9a-f]{64})"', content, re.MULTILINE)
    assert sha_match is not None, (
        "upstream.lock must record a 64-character SHA256 of the source tree"
    )


def test_upstream_native_sources_present(repo_root: Path) -> None:
    assert (repo_root / "src" / "solver.rs").is_file(), (
        "upstream src/solver.rs must be imported into the repository root"
    )
    assert (repo_root / "bindings" / "python" / "Cargo.toml").is_file(), (
        "upstream bindings/python/Cargo.toml must be imported"
    )


def test_design_readme_preserved(repo_root: Path) -> None:
    content = _read(repo_root / "README.md")
    assert "cfsolve-auto" in content, "README.md must retain the cfsolve-auto design"
    # The upstream README describes cfsolve-python; the design README must not
    # have been overwritten by it.
    assert "NativeEngine" in content or "ProfileLab" in content, (
        "README.md must retain the cfsolve-auto design content"
    )


def test_python_package_exists(repo_root: Path) -> None:
    package = repo_root / "python" / "cfsolve_auto"
    assert package.is_dir(), "python/cfsolve_auto package directory is missing"
    assert (package / "__init__.py").is_file(), (
        "python/cfsolve_auto/__init__.py is missing"
    )


def test_python_package_has_no_browser_imports(repo_root: Path) -> None:
    package = repo_root / "python" / "cfsolve_auto"
    offenders: list[str] = []
    for py_file in package.rglob("*.py"):
        if BROWSER_IMPORT_PATTERN.search(_read(py_file)):
            offenders.append(str(py_file.relative_to(repo_root)))
    assert not offenders, (
        "python/cfsolve_auto must not import browser libraries: " + ", ".join(offenders)
    )


def test_no_build_artifacts_tracked_in_git(repo_root: Path) -> None:
    """No compiled bytecode or packaging build artifacts may be committed.

    Regression test: tests/__pycache__/*.pyc were accidentally committed in the
    baseline even though __pycache__/ is git-ignored. Tracked build artifacts
    must be removed from version control.
    """
    import subprocess

    result = subprocess.run(
        ["git", "ls-files"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=True,
    )
    tracked = result.stdout.splitlines()

    def is_build_artifact(path: str) -> bool:
        normalized = path.replace("\\", "/")
        return (
            normalized.endswith(".pyc")
            or "__pycache__/" in normalized
            or ".egg-info/" in normalized
            or normalized.endswith(".egg-info")
        )

    offenders = [p for p in tracked if is_build_artifact(p)]
    assert not offenders, (
        "build artifacts must not be tracked in git: " + ", ".join(offenders)
    )
