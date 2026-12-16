"""Built-in native Profile resource integrity and fail-closed contracts."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "profiles"
PACKAGED = ROOT / "python" / "cfsolve_auto_native" / "profiles"
EXPERIMENTAL_WEBKIT = "safari-26-ios-jsd-webkit27-2-headless-experimental"


def test_source_and_packaged_profile_resources_are_identical() -> None:
    source_files = sorted(path.relative_to(SOURCE) for path in SOURCE.rglob("*") if path.is_file())
    packaged_files = sorted(path.relative_to(PACKAGED) for path in PACKAGED.rglob("*") if path.is_file())
    assert source_files == packaged_files
    for relative in source_files:
        assert (SOURCE / relative).read_bytes() == (PACKAGED / relative).read_bytes(), relative


def test_current_answers_match_the_embedded_reference_digest() -> None:
    digest = hashlib.sha256((ROOT / "src" / "stage2" / "reference.json").read_bytes()).hexdigest()[:16]
    assert digest == "f60d35ea941bf6cb"
    for name in ("safari-26-ios", "edge-158-windows"):
        answers = json.loads((SOURCE / name / "answers.json").read_text(encoding="utf-8"))
        assert answers["reference"] == digest
    stale = json.loads((SOURCE / "chrome-149-linux" / "answers.json").read_text(encoding="utf-8"))
    assert stale["reference"] != digest


def test_experimental_webkit_jsd_profile_is_explicit_and_reuses_safari_answers() -> None:
    profile_path = SOURCE / f"{EXPERIMENTAL_WEBKIT}.json"
    profile = json.loads(profile_path.read_text(encoding="utf-8"))
    note = profile["jsd_profile_note"]
    for required in ("headless", "webdriver=true", "mismatch", "BuyTea", "not a production identity"):
        assert required in note
    assert profile["answers"] == "safari-26-ios/answers.json"
    assert profile["challenge_page_answers"] == "safari-26-ios/challenge-page-answers.json"
    assert profile["jsd_clean_frame"] == f"{EXPERIMENTAL_WEBKIT}/clean-frame.json"
    frame = json.loads((SOURCE / profile["jsd_clean_frame"]).read_text(encoding="utf-8"))
    assert frame["properties"]["d.cookie"] == {"string": ""}
    assert frame["properties"]["n.webdriver"] == {"boolean": True}
    assert (PACKAGED / f"{EXPERIMENTAL_WEBKIT}.json").read_bytes() == profile_path.read_bytes()


def test_native_extension_and_stable_profile_load_when_available() -> None:
    native = pytest.importorskip("cfsolve_auto_native")
    if not native._NATIVE_AVAILABLE:
        pytest.skip("native extension is not built in this environment")
    native.Browser.impersonate("safari-26-ios")
    edge = native.Browser.impersonate("edge-158-windows")
    assert edge.has_jsd_clean_frame()
    experimental = native.Browser.impersonate(EXPERIMENTAL_WEBKIT)
    assert experimental.has_jsd_clean_frame()
    assert hasattr(native.Browser, "probe_egress")
    with pytest.raises(native.ConfigError, match="recapture this profile"):
        native.Browser.impersonate("chrome-149-linux")
