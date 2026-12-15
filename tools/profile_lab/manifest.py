"""Allowlisted, sanitized capture manifest models."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import PurePosixPath

from tools.profile_lab.models import OracleResult

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_CHALLENGE_TYPES = {
    "turnstile": "turnstile",
    "challenge": "challenge_page",
    "jsl": "clearance",
    "challenge_page": "challenge_page",
    "clearance": "clearance",
}
# Experimental capture labels, not stability or compatibility claims.
_PROFILES = {
    "safari-26-ios",
    "chrome-149-linux",
    "chrome_capture_160",
}


@dataclass(frozen=True)
class ArtifactMetadata:
    name: str
    path: str
    content_type: str
    sha256: str

    def __post_init__(self) -> None:
        if not _SHA256.fullmatch(self.sha256):
            raise ValueError("Artifact SHA256 must be 64 lowercase hexadecimal characters")
        if not self.name or PurePosixPath(self.name).name != self.name:
            raise ValueError("Artifact name must be a plain relative filename")
        if PurePosixPath(self.path).is_absolute() or ".." in PurePosixPath(self.path).parts:
            raise ValueError("Artifact path must be relative and must not traverse directories")

    def to_dict(self) -> dict[str, str]:
        return {
            "name": self.name,
            "path": self.path,
            "content_type": self.content_type,
            "sha256": self.sha256,
        }


@dataclass(frozen=True, repr=False)
class CaptureManifest:
    capture_id: str
    timestamp: datetime
    target_id: str
    challenge_type: str
    base_profile: str
    result: OracleResult
    duration_ms: int
    artifacts: tuple[ArtifactMetadata, ...] = field(default_factory=tuple)
    error: str | None = field(default=None, repr=False)
    version: str = "0.2.0"

    def __post_init__(self) -> None:
        if self.base_profile not in _PROFILES:
            raise ValueError(f"base_profile is not supported for capture: {self.base_profile!r}")
        if self.challenge_type not in _CHALLENGE_TYPES:
            raise ValueError(f"Unsupported challenge_type: {self.challenge_type!r}")
        if self.duration_ms < 0:
            raise ValueError("duration_ms must not be negative")

    def to_dict(self) -> dict:
        capture: dict = {
            "success": self.result is OracleResult.PASS,
            "duration_ms": self.duration_ms,
            "oracle_result": self.result.value,
            "artifacts": [artifact.to_dict() for artifact in self.artifacts],
        }
        if self.error is not None:
            capture["error"] = self.error
        return {
            "version": self.version,
            "capture_id": self.capture_id,
            "timestamp": self.timestamp.isoformat(),
            "target": {
                "id": self.target_id,
                "challenge_type": _CHALLENGE_TYPES[self.challenge_type],
            },
            "profile": {"base_profile": self.base_profile},
            "capture": capture,
        }

    def __repr__(self) -> str:
        return (
            "CaptureManifest("
            f"capture_id={self.capture_id!r}, timestamp={self.timestamp.isoformat()!r}, "
            f"target_id={self.target_id!r}, "
            f"challenge_type={self.challenge_type!r}, base_profile={self.base_profile!r}, "
            f"result={self.result.value!r}, duration_ms={self.duration_ms!r}, "
            f"artifacts={self.artifacts!r}, error={'[REDACTED]' if self.error else None})"
        )
