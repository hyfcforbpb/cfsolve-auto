"""Sanitized capture manifest contract tests."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, FormatChecker

from tools.profile_lab.manifest import ArtifactMetadata, CaptureManifest
from tools.profile_lab.models import OracleResult


def test_manifest_matches_existing_schema_required_fields() -> None:
    manifest = CaptureManifest(
        capture_id="12345678-1234-5678-1234-567812345678",
        timestamp=datetime(2026, 12, 11, 5, 0, tzinfo=timezone.utc),
        target_id="authorized-target",
        challenge_type="turnstile",
        base_profile="chrome-149-linux",
        result=OracleResult.PASS,
        duration_ms=125,
        artifacts=(
            ArtifactMetadata(
                name="challenge-summary",
                path="artifacts/challenge-summary.json",
                content_type="application/json",
                sha256="a" * 64,
            ),
        ),
    )

    data = manifest.to_dict()
    schema = json.loads(
        Path("tools/profile-lab/manifest_schema.json").read_text(encoding="utf-8")
    )

    for field in schema["required"]:
        assert field in data
    for field in schema["properties"]["target"]["required"]:
        assert field in data["target"]
    for field in schema["properties"]["profile"]["required"]:
        assert field in data["profile"]
    assert data["version"] == schema["properties"]["version"]["const"]
    assert data["target"]["challenge_type"] in schema["properties"]["target"]["properties"]["challenge_type"]["enum"]
    assert data["profile"]["base_profile"] in schema["properties"]["profile"]["properties"]["base_profile"]["enum"]
    assert data["capture"]["success"] is True
    assert data["capture"]["duration_ms"] == 125
    assert data["capture"]["artifacts"][0]["sha256"] == "a" * 64
    assert data["capture"]["oracle_result"] == "PASS"
    json.loads(json.dumps(data))
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(data)
    assert "url" not in data["target"]
    assert "authorization" not in data["target"]


def test_manifest_omits_raw_secrets_html_and_acceptance_names() -> None:
    manifest = CaptureManifest(
        capture_id="12345678-1234-5678-1234-567812345678",
        timestamp=datetime(2026, 12, 11, 5, 0, tzinfo=timezone.utc),
        target_id="authorized-target",
        challenge_type="turnstile",
        base_profile="chrome-149-linux",
        result=OracleResult.FAIL,
        duration_ms=0,
        error="RuntimeError: [REDACTED]",
        artifacts=(
            ArtifactMetadata(
                name="redacted-summary",
                path="artifacts/summary.json",
                content_type="application/json",
                sha256="b" * 64,
            ),
        ),
    )

    serialized = repr(manifest) + json.dumps(manifest.to_dict())
    for forbidden in (
        "cf_clearance",
        "cf-secret",
        "token-secret",
        "proxy-secret",
        "proxy-user",
        "proxy-password",
        "<html>",
        "raw_html",
        "cookies",
        "tokens",
    ):
        assert forbidden not in serialized


def test_artifact_metadata_rejects_non_sha256_digest() -> None:
    with pytest.raises(ValueError, match="SHA256"):
        ArtifactMetadata(
            name="summary",
            path="summary.json",
            content_type="application/json",
            sha256="not-a-digest",
        )


@pytest.mark.parametrize("profile", ["chrome_capture_160"])
def test_manifest_accepts_experimental_capture_profile_names(profile: str) -> None:
    """Experimental capture labels must survive the runner-to-manifest boundary."""
    manifest = CaptureManifest(
        capture_id="12345678-1234-5678-1234-567812345678",
        timestamp=datetime(2026, 12, 11, 5, 0, tzinfo=timezone.utc),
        target_id="authorized-target",
        challenge_type="turnstile",
        base_profile=profile,
        result=OracleResult.PASS,
        duration_ms=0,
    )

    assert manifest.to_dict()["profile"]["base_profile"] == profile


def test_manifest_rejects_noncanonical_profile_instead_of_invalid_schema() -> None:
    with pytest.raises(ValueError, match="base_profile"):
        CaptureManifest(
            capture_id="12345678-1234-5678-1234-567812345678",
            timestamp=datetime(2026, 12, 11, 5, 0, tzinfo=timezone.utc),
            target_id="authorized-target",
            challenge_type="turnstile",
            base_profile="unapproved-profile",
            result=OracleResult.FAIL,
            duration_ms=0,
        )
