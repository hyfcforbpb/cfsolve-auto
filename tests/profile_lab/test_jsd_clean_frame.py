"""Maintenance-only WebKit JSD clean-frame capture contracts."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tools.profile_lab import jsd_clean_frame


def test_capture_is_webkit_about_blank_and_never_reads_cookie_values() -> None:
    source = Path(jsd_clean_frame.__file__).read_text(encoding="utf-8")
    assert "playwright.webkit.launch(headless=True)" in source
    assert 'page.goto("about:blank"' in source
    assert "path === 'd.cookie'" in source
    assert "properties[path] = {string: ''}" in source
    assert "new_cdp_session" not in source
    assert "chromium" not in source
    assert "cookieValueRead: false" in source


def test_validate_clean_frame_returns_only_metadata() -> None:
    profile = {
        "properties": {
            "document": "object",
            "n.webdriver": {"boolean": True},
            "d.cookie": {"string": ""},
        }
    }
    report = jsd_clean_frame.validate_clean_frame(profile)
    assert report == {
        "property_count": 3,
        "counts": {"window": 1, "navigator": 1, "document": 1},
        "webdriver": True,
        "cookie_value_recorded": False,
    }
    with pytest.raises(ValueError, match="d.cookie"):
        jsd_clean_frame.validate_clean_frame({"properties": {"d.cookie": {"string": "secret"}}})
    with pytest.raises(ValueError, match="properties"):
        jsd_clean_frame.validate_clean_frame({"properties": {}})


def test_atomic_write_json_replaces_the_target(tmp_path: Path) -> None:
    output = tmp_path / "frame.json"
    jsd_clean_frame.atomic_write_json(output, {"properties": {"d.cookie": {"string": ""}}})
    assert json.loads(output.read_text(encoding="utf-8"))["properties"]["d.cookie"] == {"string": ""}
    assert not list(tmp_path.glob("*.tmp"))


def test_cli_requires_an_explicit_output() -> None:
    with pytest.raises(SystemExit) as error:
        jsd_clean_frame.main([])
    assert error.value.code == 2
