"""Data models for the deterministic maintenance incident pipeline.

All models are explicit dataclasses with stable, content-derived identifiers.
Secret material (raw payloads, cookies, tokens, proxy credentials) is never
persisted or serialised — only allowlisted, non-sensitive fields survive.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Classification(str, Enum):
    """Possible root-cause classifications for an incident."""

    TARGET = "TARGET"
    NETWORK = "NETWORK"
    RUNNER = "RUNNER"
    RATE_LIMIT = "RATE_LIMIT"
    UPSTREAM = "UPSTREAM"
    PROFILE = "PROFILE"
    DEPENDENCY = "DEPENDENCY"
    CORE_EVOLUTION = "CORE_EVOLUTION"
    AMBIGUOUS = "AMBIGUOUS"


@dataclass(frozen=True)
class Evidence:
    """Allowlisted, non-secret evidence attached to an incident.

    ``raw_payload`` is accepted at construction time (so callers can pass
    through what they observed) but is NEVER serialised or persisted.
    """

    signals: tuple[str, ...] = ()
    profile_stale: bool = False
    profile_content_hash: str = ""
    user_agent: str = ""
    raw_payload: str = field(default="", repr=False, compare=False)

    def __post_init__(self) -> None:
        if isinstance(self.signals, list):
            object.__setattr__(self, "signals", tuple(self.signals))

    def to_dict(self) -> dict[str, Any]:
        """Serialise only non-secret fields. raw_payload is dropped."""
        return {
            "signals": list(self.signals),
            "profile_stale": self.profile_stale,
            "profile_content_hash": self.profile_content_hash,
            "user_agent": self.user_agent,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Evidence:
        return cls(
            signals=tuple(data.get("signals", ())),
            profile_stale=bool(data.get("profile_stale", False)),
            profile_content_hash=data.get("profile_content_hash", ""),
            user_agent=data.get("user_agent", ""),
            raw_payload=data.get("raw_payload", ""),
        )


@dataclass(frozen=True)
class Incident:
    """A single observed incident with content-stable identity."""

    target_host: str
    kind: str
    base_sha: str
    evidence: Evidence

    @property
    def id(self) -> str:
        """Content-stable identifier derived from non-secret fields."""
        canonical = json.dumps(
            {
                "target_host": self.target_host,
                "kind": self.kind,
                "base_sha": self.base_sha,
                "evidence": self.evidence.to_dict(),
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "target_host": self.target_host,
            "kind": self.kind,
            "base_sha": self.base_sha,
            "evidence": self.evidence.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Incident:
        return cls(
            target_host=data["target_host"],
            kind=data["kind"],
            base_sha=data["base_sha"],
            evidence=Evidence.from_dict(data.get("evidence", {})),
        )


@dataclass(frozen=True)
class Candidate:
    """A proposed remediation candidate tied to a specific base SHA.

    Candidates expire automatically when the repository base SHA moves on.
    """

    incident_id: str
    kind: Classification
    base_sha: str
    summary: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "kind": self.kind.value,
            "base_sha": self.base_sha,
            "summary": self.summary,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Candidate:
        return cls(
            incident_id=data["incident_id"],
            kind=Classification(data["kind"]),
            base_sha=data["base_sha"],
            summary=data["summary"],
        )


@dataclass(frozen=True)
class ClassificationResult:
    """Outcome of classifying a single incident."""

    incident_id: str
    classification: Classification
    candidates: list[Candidate] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "classification": self.classification.value,
            "candidates": [c.to_dict() for c in self.candidates],
        }
