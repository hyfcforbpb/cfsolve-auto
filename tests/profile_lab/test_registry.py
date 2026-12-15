"""Tests for the authorized target registry."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tools.profile_lab import TargetRegistry
from tools.profile_lab.models import Target


def _write(tmp_path: Path, payload: dict) -> Path:
    path = tmp_path / "targets.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _valid_target(**overrides) -> dict:
    base = {
        "id": "t1",
        "url": "https://example.com/protected",
        "challenge_type": "turnstile",
        "authorization": {
            "owner": "sec@example.com",
            "ticket": "SEC-1",
            "expires_at": "2099-01-01T00:00:00Z",
        },
        "acceptance_oracle": {
            "kind": "cookie",
            "name": "cf_clearance",
            "secret": True,
        },
        "expected_egress": "203.0.113.10",
    }
    base.update(overrides)
    return base


def _valid_payload(**target_overrides) -> dict:
    return {"version": 1, "targets": [_valid_target(**target_overrides)]}


def test_expected_egress_must_be_a_valid_ip(tmp_path: Path) -> None:
    path = _write(tmp_path, _valid_payload(expected_egress="not-an-ip"))
    with pytest.raises(ValueError):
        TargetRegistry.load(path)


def test_load_valid_registry(tmp_path: Path) -> None:
    path = _write(tmp_path, _valid_payload())
    registry = TargetRegistry.load(path)
    assert len(registry.targets) == 1
    target = registry.targets[0]
    assert isinstance(target, Target)
    assert target.id == "t1"
    assert target.url == "https://example.com/protected"
    assert target.challenge_type == "turnstile"
    assert target.expected_egress == "203.0.113.10"


def test_registry_loads_egress_probe_without_exporting_proxy_credentials(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        _valid_payload(
            egress_observation_url="https://egress.test/ip",
            upstream_proxy="http://user:pass@proxy.test:8080",
        ),
    )
    registry = TargetRegistry.load(path)
    target = registry.targets[0]
    assert target.egress_observation_url == "https://egress.test/ip"
    assert target.upstream_proxy == "http://user:pass@proxy.test:8080"
    serialized = repr(target) + json.dumps(registry.to_manifest())
    assert "user:pass" not in serialized
    assert "upstream_proxy" not in serialized
    assert "egress_observation_url" not in serialized


def test_load_example_fixture(repo_root: Path) -> None:
    registry = TargetRegistry.load(repo_root / "tests" / "live" / "targets.example.json")
    assert len(registry.targets) == 1


def test_missing_url_rejected(tmp_path: Path) -> None:
    payload = _valid_payload()
    del payload["targets"][0]["url"]
    path = _write(tmp_path, payload)
    with pytest.raises(ValueError, match="url"):
        TargetRegistry.load(path)


def test_missing_authorization_rejected(tmp_path: Path) -> None:
    payload = _valid_payload()
    del payload["targets"][0]["authorization"]
    path = _write(tmp_path, payload)
    with pytest.raises(ValueError, match="authorization"):
        TargetRegistry.load(path)


def test_missing_challenge_type_rejected(tmp_path: Path) -> None:
    payload = _valid_payload()
    del payload["targets"][0]["challenge_type"]
    path = _write(tmp_path, payload)
    with pytest.raises(ValueError, match="challenge_type"):
        TargetRegistry.load(path)


def test_unsupported_challenge_type_rejected(tmp_path: Path) -> None:
    path = _write(tmp_path, _valid_payload(challenge_type="recaptcha-v3"))
    with pytest.raises(ValueError, match="challenge_type"):
        TargetRegistry.load(path)


def test_duplicate_target_ids_rejected(tmp_path: Path) -> None:
    payload = {"version": 1, "targets": [_valid_target(), _valid_target()]}
    path = _write(tmp_path, payload)
    with pytest.raises(ValueError, match="duplicate"):
        TargetRegistry.load(path)


def test_http_url_rejected(tmp_path: Path) -> None:
    path = _write(tmp_path, _valid_payload(url="http://example.com/protected"))
    with pytest.raises(ValueError, match="https"):
        TargetRegistry.load(path)


def test_url_with_credentials_rejected(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        _valid_payload(url="https://user:pass@example.com/protected"),
    )
    with pytest.raises(ValueError, match="credential"):
        TargetRegistry.load(path)


def test_expired_authorization_rejected(tmp_path: Path) -> None:
    payload = _valid_payload()
    payload["targets"][0]["authorization"]["expires_at"] = "2000-01-01T00:00:00Z"
    path = _write(tmp_path, payload)
    with pytest.raises(ValueError, match="expired"):
        TargetRegistry.load(path)


def test_missing_acceptance_oracle_rejected(tmp_path: Path) -> None:
    payload = _valid_payload()
    del payload["targets"][0]["acceptance_oracle"]
    path = _write(tmp_path, payload)
    with pytest.raises(ValueError, match="acceptance_oracle"):
        TargetRegistry.load(path)


def test_secret_fields_absent_from_serialized_manifest(tmp_path: Path) -> None:
    path = _write(tmp_path, _valid_payload())
    registry = TargetRegistry.load(path)
    manifest = registry.to_manifest()
    serialized = json.dumps(manifest)
    assert "cf_clearance" not in serialized
    assert "secret" not in serialized


def test_secret_fields_absent_from_repr(tmp_path: Path) -> None:
    path = _write(tmp_path, _valid_payload())
    registry = TargetRegistry.load(path)
    target = registry.targets[0]
    assert "cf_clearance" not in repr(target)
    assert "cf_clearance" not in repr(registry)


def test_registry_is_immutable(tmp_path: Path) -> None:
    path = _write(tmp_path, _valid_payload())
    registry = TargetRegistry.load(path)
    with pytest.raises(Exception):
        registry.targets = ()  # type: ignore[misc]
    target = registry.targets[0]
    with pytest.raises(Exception):
        target.id = "other"  # type: ignore[misc]
