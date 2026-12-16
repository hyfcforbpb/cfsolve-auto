"""Verify an installed wheel outside the source tree and its test conftest."""

from __future__ import annotations

import importlib
import importlib.metadata
import json
import sys
import sysconfig
from pathlib import Path


def _inside_environment(module: str) -> None:
    imported = importlib.import_module(module)
    file = getattr(imported, "__file__", None)
    if file is None:
        raise AssertionError(f"{module} has no importable file")
    resolved = Path(file).resolve()
    roots = {
        Path(sysconfig.get_paths()["purelib"]).resolve(),
        Path(sysconfig.get_paths()["platlib"]).resolve(),
    }
    if not any(resolved.is_relative_to(root) for root in roots):
        raise AssertionError(f"{module} was imported outside the isolated environment")


def main() -> None:
    for module in (
        "cfsolve_auto",
        "cfsolve_auto.bundle",
        "cfsolve_auto_native",
        "cfsolve_auto_native._native",
    ):
        _inside_environment(module)

    import cfsolve_auto_native as native

    if not native._NATIVE_AVAILABLE:
        raise AssertionError("native extension is unavailable")
    native.Browser.impersonate("safari-26-ios")
    edge = native.Browser.impersonate("edge-158-windows")
    if not edge.has_jsd_clean_frame():
        raise AssertionError("packaged Edge clean-frame is missing")
    experimental = native.Browser.impersonate("safari-26-ios-jsd-webkit27-2-headless-experimental")
    if not experimental.has_jsd_clean_frame():
        raise AssertionError("packaged experimental WebKit clean-frame is missing")
    if not hasattr(native.Browser, "probe_egress"):
        raise AssertionError("maintenance egress API is missing")
    if not hasattr(native.Browser, "clear_fetched_with_cookie_sources"):
        raise AssertionError("source-aware fetched-page API is missing")
    requirements = importlib.metadata.requires("cfsolve-python") or ()
    if not any(item.split(";", 1)[0].strip().lower().startswith("cryptography") for item in requirements):
        raise AssertionError("wheel metadata omits cryptography")
    forbidden = {"playwright", "selenium", "pyppeteer"}
    if forbidden.intersection(sys.modules):
        raise AssertionError("production wheel imported a browser driver")
    print(json.dumps({
        "status": "PASS",
        "python": f"{sys.version_info.major}.{sys.version_info.minor}",
        "native": True,
        "high_level_package": True,
        "bundle": True,
        "profiles": True,
        "browser_driver_imported": False,
    }, sort_keys=True))


if __name__ == "__main__":
    main()
