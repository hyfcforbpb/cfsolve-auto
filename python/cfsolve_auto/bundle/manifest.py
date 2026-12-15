"""Immutable, content-addressed ProfileBundle manifests.

The profile payload is canonical JSON. Its SHA256 digest, not the friendly
bundle name, is the native/cache identity. This module manages ProfileBundles
only; native core package replacement remains staged and externally supervised.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Mapping


class BundleError(ValueError):
    """Base class for rejected ProfileBundles."""


class IncompatibleBundleError(BundleError):
    """The bundle does not support this core, schema, or browser runtime."""


class InvalidBundleSignatureError(BundleError):
    """The bundle signature or signed content is invalid."""


def canonical_json(value: Any) -> str:
    """Return the canonical JSON representation used for hashing/signing."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def _immutable_json(value: Any) -> Any:
    """Recursively freeze JSON containers after canonical validation."""
    canonical_json(value)
    if isinstance(value, dict):
        return MappingProxyType({key: _immutable_json(item) for key, item in value.items()})
    if isinstance(value, list):
        return tuple(_immutable_json(item) for item in value)
    return value


def _mutable_json(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _mutable_json(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_mutable_json(item) for item in value]
    return value


def _version_tuple(version: str) -> tuple[int, ...]:
    if not isinstance(version, str) or not re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", version):
        raise IncompatibleBundleError("core versions must contain numeric components")
    return tuple(int(component) for component in version.split("."))


@dataclass(frozen=True)
class ProfileBundleManifest:
    """Signed metadata and immutable profile data for one native bundle."""

    name: str
    profile: Mapping[str, Any] = field(repr=False)
    schema_version: int
    browser_identity: Mapping[str, Any]
    min_core_version: str
    max_core_version: str
    created_at: str
    content_sha256: str = field(init=False)

    def __post_init__(self) -> None:
        if not self.name:
            raise ValueError("bundle name must be non-empty")
        if not isinstance(self.schema_version, int) or self.schema_version < 1:
            raise ValueError("schema_version must be a positive integer")
        if _version_tuple(self.min_core_version) > _version_tuple(self.max_core_version):
            raise ValueError("min_core_version must not exceed max_core_version")
        # Deep-copy JSON data so later caller mutations cannot alter a signed
        # manifest or its content identity. Canonicalization validates JSON.
        profile = _immutable_json(_mutable_json(self.profile))
        browser_identity = _immutable_json(_mutable_json(self.browser_identity))
        object.__setattr__(self, "profile", profile)
        object.__setattr__(self, "browser_identity", browser_identity)
        object.__setattr__(
            self,
            "content_sha256",
            hashlib.sha256(canonical_json(_mutable_json(profile)).encode("utf-8")).hexdigest(),
        )

    def to_dict(self) -> dict[str, Any]:
        """Return the complete unsigned bundle document."""
        return {
            "name": self.name,
            "profile": _mutable_json(self.profile),
            "schema_version": self.schema_version,
            "browser_identity": _mutable_json(self.browser_identity),
            "min_core_version": self.min_core_version,
            "max_core_version": self.max_core_version,
            "created_at": self.created_at,
            "content_sha256": self.content_sha256,
        }

    def signing_dict(self) -> dict[str, Any]:
        """Return every signed field; no metadata is silently unsigned."""
        return self.to_dict()

    def to_json(self) -> str:
        return canonical_json(self.to_dict())

    def signing_json(self) -> str:
        return canonical_json(self.signing_dict())

    @classmethod
    def from_dict(cls, document: Mapping[str, Any]) -> "ProfileBundleManifest":
        values = dict(document)
        embedded_hash = values.pop("content_sha256", None)
        values.pop("signature", None)
        manifest = cls(**values)
        if embedded_hash != manifest.content_sha256:
            raise InvalidBundleSignatureError("content_sha256 does not match profile content")
        return manifest

    @classmethod
    def from_json(cls, bundle_json: str) -> "ProfileBundleManifest":
        document = json.loads(bundle_json)
        if not isinstance(document, dict):
            raise ValueError("bundle JSON must contain an object")
        return cls.from_dict(document)

    def check_compatibility(
        self,
        *,
        core_version: str,
        schema_version: int,
        browser_identity: Mapping[str, Any],
    ) -> None:
        """Reject any core, schema, or exact browser-identity mismatch."""
        core = _version_tuple(core_version)
        if not (_version_tuple(self.min_core_version) <= core <= _version_tuple(self.max_core_version)):
            raise IncompatibleBundleError("bundle does not support this core version")
        if self.schema_version != schema_version:
            raise IncompatibleBundleError("bundle schema version is incompatible")
        if dict(self.browser_identity) != dict(browser_identity):
            raise IncompatibleBundleError("bundle browser identity is incompatible")
