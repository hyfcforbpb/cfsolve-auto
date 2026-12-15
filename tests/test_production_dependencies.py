"""Verify that production modules do not import browser packages."""

from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest

BROWSER_MODULES = {
    "playwright",
    "selenium",
    "pyppeteer",
    "splinter",
    "mechanicalsoup",
    "requests_html",
    "browser",
    "webbrowser",
}


def _imports_in_file(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    imports: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                imports.add(node.module.split(".")[0])
    return imports


def test_production_modules_do_not_import_browsers() -> None:
    package_dir = Path(__file__).resolve().parent.parent / "python" / "cfsolve_auto"
    production_files = [
        package_dir / "backend.py",
        package_dir / "native_backend.py",
        package_dir / "routing.py",
        package_dir / "scheduler.py",
        package_dir / "solver.py",
        package_dir / "errors.py",
        package_dir / "logging.py",
    ]
    for path in production_files:
        if not path.exists():
            pytest.fail(f"production module missing: {path}")
        imports = _imports_in_file(path)
        browser_imports = imports & BROWSER_MODULES
        assert not browser_imports, f"{path.name} imports browser modules: {browser_imports}"


def test_production_modules_do_not_import_browser_submodules() -> None:
    package_dir = Path(__file__).resolve().parent.parent / "python" / "cfsolve_auto"
    production_files = [
        package_dir / "backend.py",
        package_dir / "native_backend.py",
        package_dir / "routing.py",
        package_dir / "scheduler.py",
        package_dir / "solver.py",
        package_dir / "errors.py",
        package_dir / "logging.py",
    ]
    for path in production_files:
        if not path.exists():
            pytest.fail(f"production module missing: {path}")
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                for browser in BROWSER_MODULES:
                    assert not node.module.startswith(browser), (
                        f"{path.name} imports from browser module {node.module}"
                    )
