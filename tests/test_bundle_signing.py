"""Signed, content-addressed ProfileBundle manifest contracts."""

from __future__ import annotations

import dataclasses
import hashlib
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cfsolve_auto.bundle import (
    IncompatibleBundleError,
    InvalidBundleSignatureError,
    ProfileBundleManifest,
    sign_bundle,
    verify_bundle,
)


def make_manifest(**overrides) -> ProfileBundleManifest:
    profile = {
        "fingerprint": {"user_agent": "Example Agent/149.0"},
        "answers": {"challenge": [1, 2, 3]},
        "challenge_page_answers": {"challenge": ["a", "b"]},
    }
    values = {
        "name": "release-name-is-not-identity",
        "profile": profile,
        "schema_version": 1,
        "browser_identity": {
            "name": "chrome",
            "version": "149.0.0.0",
            "platform": "linux",
        },
        "min_core_version": "1.0.0",
        "max_core_version": "2.0.0",
        "created_at": "2026-12-11T00:00:00Z",
    }
    values.update(overrides)
    return ProfileBundleManifest(**values)


def test_content_sha256_is_derived_from_canonical_profile_json() -> None:
    profile = {"z": [2, 1], "a": {"snowman": "☃"}}
    manifest = make_manifest(profile=profile)
    expected = hashlib.sha256(
        b'{"a":{"snowman":"\xe2\x98\x83"},"z":[2,1]}'
    ).hexdigest()

    assert manifest.content_sha256 == expected
    assert manifest.content_sha256 == make_manifest(
        name="a-different-name", profile={"a": {"snowman": "☃"}, "z": [2, 1]}
    ).content_sha256
    assert manifest.content_sha256 != make_manifest(
        profile={"a": {"snowman": "different"}, "z": [2, 1]}
    ).content_sha256


def test_manifest_is_immutable_and_round_trips_bundle_json() -> None:
    manifest = make_manifest()
    restored = ProfileBundleManifest.from_json(manifest.to_json())

    assert restored == manifest
    assert json.loads(manifest.to_json())["content_sha256"] == manifest.content_sha256
    with pytest.raises(dataclasses.FrozenInstanceError):
        manifest.name = "changed"


def test_nested_profile_and_browser_identity_are_immutable() -> None:
    profile = {"fingerprint": {"user_agent": "before"}}
    manifest = make_manifest(profile=profile)
    profile["fingerprint"]["user_agent"] = "caller-mutation"

    assert manifest.profile["fingerprint"]["user_agent"] == "before"
    with pytest.raises(TypeError):
        manifest.profile["fingerprint"]["user_agent"] = "manifest-mutation"
    with pytest.raises(TypeError):
        manifest.browser_identity["version"] = "manifest-mutation"


def test_valid_ed25519_signature_passes() -> None:
    key = Ed25519PrivateKey.generate()
    manifest = make_manifest()
    signature = sign_bundle(manifest, key)

    assert verify_bundle(manifest, signature, key.public_key()) is True


def test_tampering_with_signed_payload_fails() -> None:
    key = Ed25519PrivateKey.generate()
    signature = sign_bundle(make_manifest(), key)
    tampered = make_manifest(name="renamed-after-signing")

    with pytest.raises(InvalidBundleSignatureError):
        verify_bundle(tampered, signature, key.public_key())


def test_tampering_with_embedded_content_hash_fails() -> None:
    key = Ed25519PrivateKey.generate()
    manifest = make_manifest()
    signature = sign_bundle(manifest, key)
    document = json.loads(manifest.to_json())
    document["content_sha256"] = "0" * 64
    with pytest.raises(InvalidBundleSignatureError):
        ProfileBundleManifest.from_dict(document)


def test_wrong_verification_key_fails() -> None:
    signing_key = Ed25519PrivateKey.generate()
    wrong_key = Ed25519PrivateKey.generate()
    signature = sign_bundle(make_manifest(), signing_key)

    with pytest.raises(InvalidBundleSignatureError):
        verify_bundle(make_manifest(), signature, wrong_key.public_key())


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("min_core_version", "1.1.0"),
        ("max_core_version", "0.9.0"),
        ("schema_version", 2),
        ("browser_identity", {"name": "chrome", "version": "150.0.0.0", "platform": "linux"}),
        ("browser_identity", {"name": "firefox", "version": "149.0.0.0", "platform": "linux"}),
        ("browser_identity", {"name": "chrome", "version": "149.0.0.0", "platform": "windows"}),
    ],
)
def test_incompatible_core_schema_and_browser_versions_fail(field, value) -> None:
    overrides = {field: value}
    if field == "max_core_version":
        overrides["min_core_version"] = "0.1.0"
    manifest = make_manifest(**overrides)

    with pytest.raises(IncompatibleBundleError):
        manifest.check_compatibility(
            core_version="1.0.0",
            schema_version=1,
            browser_identity={
                "name": "chrome",
                "version": "149.0.0.0",
                "platform": "linux",
            },
        )


def test_compatible_core_schema_and_browser_versions_pass() -> None:
    manifest = make_manifest()

    manifest.check_compatibility(
        core_version="1.5.0",
        schema_version=1,
        browser_identity={
            "name": "chrome",
            "version": "149.0.0.0",
            "platform": "linux",
        },
    )


def test_signatures_cover_the_entire_signed_manifest() -> None:
    key = Ed25519PrivateKey.generate()
    manifest = make_manifest()
    signature = sign_bundle(manifest, key)

    replacements = {
        "schema_version": 2,
        "browser_identity": {"name": "tampered"},
        "min_core_version": "0.5.0",
        "created_at": "tampered",
    }
    for field, value in replacements.items():
        tampered = dataclasses.replace(manifest, **{field: value})
        with pytest.raises(InvalidBundleSignatureError):
            verify_bundle(tampered, signature, key.public_key())
