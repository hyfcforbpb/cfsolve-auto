"""Gate 0 saved-fixture inventory, integrity, and staleness checks."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path

import pytest

from tools.profile_lab.offline_fixture_gate import (
    fnv1a64,
    validate_manifest,
    validate_manifest_document,
)

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "tests" / "fixtures" / "gate0" / "manifest.json"
REFERENCE_ROOT = Path(r"E:\code\cfsolve")
CAPTURE_ROOT = Path(r"E:\code\cfsolve-auto")
EXPECTED_FIXTURES = {"buytea-current", *(f"native-live{number}" for number in range(1, 14) if number != 12)}


def _read_manifest() -> dict:
    return json.loads(MANIFEST.read_text(encoding="utf-8"))


def _walk_keys(value):
    if isinstance(value, dict):
        for key, child in value.items():
            yield key
            yield from _walk_keys(child)
    elif isinstance(value, list):
        for child in value:
            yield from _walk_keys(child)


def test_manifest_covers_every_available_live_build_without_sensitive_fields() -> None:
    document = _read_manifest()
    assert {fixture["id"] for fixture in document["fixtures"]} == EXPECTED_FIXTURES
    assert document["required_live_builds"] == list(range(1, 14))
    assert [item["build"] for item in document["missing"]] == ["native-live12"]

    forbidden = {
        "cookie", "cookies", "token", "tokens", "secret", "secrets",
        "raw", "raw_payload", "payload", "payloads", "source_text",
        "program_base64", "authorization", "set_cookie",
    }
    assert forbidden.intersection(_walk_keys(document)) == set()
    serialized = json.dumps(document, sort_keys=True)
    assert "{{" not in serialized
    assert "PLACEHOLDER" not in serialized.upper()
    assert "CHANGEME" not in serialized.upper()


@pytest.mark.skipif(
    not (REFERENCE_ROOT / "target" / "issue-52").is_dir()
    or not (CAPTURE_ROOT / ".agents" / "current-buytea").is_dir(),
    reason="local saved Gate 0 artifacts are not installed",
)
def test_saved_fixtures_are_complete_current_and_independently_oracled() -> None:
    result = validate_manifest(MANIFEST, reference_root=REFERENCE_ROOT, capture_root=CAPTURE_ROOT)
    assert not result.errors
    assert result.validated_fixtures == len(EXPECTED_FIXTURES)
    assert result.total_bytes_read <= 64 * 1024 * 1024


def test_validator_rejects_stale_source_program_and_oracle(tmp_path: Path) -> None:
    source = tmp_path / "source.js"
    source.write_bytes(b"var fixture = 1;\n")
    program_bytes = b"\x00\x01\x02\x03\x04"
    program = tmp_path / "program.txt"
    encoded = base64.b64encode(program_bytes)
    program.write_bytes(encoded)
    oracle = tmp_path / "oracle.txt"
    oracle.write_text("independent oracle: pass\n", encoding="utf-8")

    fixture = {
        "id": "native-live1",
        "build": "native-live1",
        "route": "/resources/js-protected",
        "source": {
            "root": "reference", "path": "source.js",
            "sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
            "bytes": source.stat().st_size,
        },
        "program": {
            "root": "reference", "path": "program.txt", "encoding": "base64",
            "artifact_sha256": hashlib.sha256(encoded).hexdigest(),
            "decoded_sha256": hashlib.sha256(program_bytes).hexdigest(),
            "decoded_bytes": len(program_bytes), "fnv1a64": f"{fnv1a64(program_bytes):016x}",
        },
        "expected": {"stage": "prepared_session", "outcome": "pass"},
        "oracles": [{
            "root": "reference", "path": "oracle.txt",
            "sha256": hashlib.sha256(oracle.read_bytes()).hexdigest(),
            "marker": "independent oracle: pass",
        }],
    }
    document = {
        "schema_version": 1,
        "manifest_id": "synthetic-gate0-test",
        "required_live_builds": [1],
        "fixtures": [fixture],
        "missing": [],
    }
    assert not validate_manifest_document(document, reference_root=tmp_path).errors

    stale = copy.deepcopy(document)
    stale["fixtures"][0]["source"]["sha256"] = "0" * 64
    stale["fixtures"][0]["program"]["decoded_bytes"] += 1
    stale["fixtures"][0]["oracles"][0]["sha256"] = "f" * 64
    errors = validate_manifest_document(stale, reference_root=tmp_path).errors
    assert any("source SHA-256" in error for error in errors)
    assert any("decoded length" in error for error in errors)
    assert any("oracle SHA-256" in error for error in errors)


def test_validator_rejects_duplicate_fixture_identities(tmp_path: Path) -> None:
    source = tmp_path / "source.js"
    source.write_bytes(b"var oneRealFixture = 1;\n")
    program_bytes = b"\x00\x01\x02\x03\x04"
    encoded = base64.b64encode(program_bytes)
    (tmp_path / "program.txt").write_bytes(encoded)
    oracle = tmp_path / "oracle.txt"
    oracle.write_text("independent oracle: pass\n", encoding="utf-8")

    def fixture(number: int) -> dict:
        return {
            "id": f"native-live{number}", "build": f"native-live{number}",
            "route": "/resources/js-protected",
            "source": {
                "root": "reference", "path": "source.js",
                "sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
                "bytes": source.stat().st_size,
            },
            "program": {
                "root": "reference", "path": "program.txt", "encoding": "base64",
                "artifact_sha256": hashlib.sha256(encoded).hexdigest(),
                "decoded_sha256": hashlib.sha256(program_bytes).hexdigest(),
                "decoded_bytes": len(program_bytes), "fnv1a64": f"{fnv1a64(program_bytes):016x}",
            },
            "expected": {"stage": "prepared_session", "outcome": "pass"},
            "oracles": [{
                "root": "reference", "path": "oracle.txt",
                "sha256": hashlib.sha256(oracle.read_bytes()).hexdigest(),
                "marker": "independent oracle: pass",
            }],
        }

    document = {
        "schema_version": 1, "manifest_id": "synthetic-gate0-test",
        "required_live_builds": [1, 2], "fixtures": [fixture(1), fixture(2)], "missing": [],
    }
    errors = validate_manifest_document(document, reference_root=tmp_path).errors
    assert any("duplicate source identity" in error for error in errors)
    assert any("duplicate decoded program identity" in error for error in errors)


def test_validator_rejects_placeholder_and_noncanonical_program(tmp_path: Path) -> None:
    (tmp_path / "source.js").write_bytes(b"placeholder\n")
    (tmp_path / "program.txt").write_bytes(b"not base64!")
    (tmp_path / "oracle.txt").write_text("placeholder\n", encoding="utf-8")
    fixture = {
        "id": "native-live1", "build": "native-live1", "route": "/resources/js-protected",
        "source": {"root": "reference", "path": "source.js", "sha256": "0" * 64, "bytes": 12},
        "program": {
            "root": "reference", "path": "program.txt", "encoding": "base64",
            "artifact_sha256": "0" * 64, "decoded_sha256": "0" * 64,
            "decoded_bytes": 4, "fnv1a64": "0000000000000000",
        },
        "expected": {"stage": "PLACEHOLDER", "outcome": "pass"},
        "oracles": [{"root": "reference", "path": "oracle.txt", "sha256": "0" * 64, "marker": "placeholder"}],
    }
    document = {
        "schema_version": 1, "manifest_id": "synthetic-gate0-test",
        "required_live_builds": [1], "fixtures": [fixture], "missing": [],
    }
    errors = validate_manifest_document(document, reference_root=tmp_path).errors
    assert any("placeholder" in error.lower() for error in errors)
    assert any("base64" in error.lower() for error in errors)
