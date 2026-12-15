"""Immutable data models for ProfileLab."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class OracleResult(str, Enum):
    """Outcome of evaluating an evidence set against the acceptance oracle."""

    PASS = "PASS"
    FAIL = "FAIL"
    INCONCLUSIVE = "INCONCLUSIVE"


@dataclass(frozen=True)
class Authorization:
    """Explicit authorization record for a target."""

    owner: str
    ticket: str
    expires_at: str  # ISO-8601 UTC timestamp

    def __repr__(self) -> str:  # pragma: no cover - defensive
        return f"Authorization(owner={self.owner!r}, ticket={self.ticket!r}, expires_at={self.expires_at!r})"


@dataclass(frozen=True)
class AcceptanceOracle:
    """Independent acceptance check definition.

    The ``name`` field identifies the cookie or token that proves challenge
    acceptance. It is treated as sensitive and is excluded from serialized
    manifests and repr output.
    """

    kind: str  # "cookie" or "token"
    name: str = field(repr=False)
    secret: bool = field(default=True, repr=False)

    def __repr__(self) -> str:
        return f"AcceptanceOracle(kind={self.kind!r})"


@dataclass(frozen=True)
class Target:
    """A single authorized challenge target."""

    id: str
    url: str
    challenge_type: str
    authorization: Authorization
    acceptance_oracle: AcceptanceOracle
    expected_egress: Optional[str] = None
    egress_observation_url: Optional[str] = None
    upstream_proxy: Optional[str] = field(default=None, repr=False)

    def __repr__(self) -> str:
        return (
            f"Target(id={self.id!r}, url={self.url!r}, "
            f"challenge_type={self.challenge_type!r}, "
            f"authorization={self.authorization!r}, "
            f"acceptance_oracle={self.acceptance_oracle!r}, "
            f"expected_egress={self.expected_egress!r})"
        )


@dataclass(frozen=True)
class EvidenceSet:
    """Observed evidence from a single challenge-solving attempt."""

    target_id: str
    http_status: Optional[int]
    challenge_observed: bool
    challenge_type: Optional[str]
    token_accepted: bool
    cookie_accepted: bool
    negative_control_passed: bool
    observed_egress: Optional[str]
    expected_egress: Optional[str]
    accepted_http_status: Optional[int] = None
    accepted_body_nonempty: bool = False
    accepted_same_origin: bool = False
    expected_challenge_type: Optional[str] = None

    def __repr__(self) -> str:
        return (
            f"EvidenceSet(target_id={self.target_id!r}, "
            f"http_status={self.http_status!r}, "
            f"challenge_observed={self.challenge_observed!r}, "
            f"challenge_type={self.challenge_type!r}, "
            f"negative_control_passed={self.negative_control_passed!r}, "
            f"observed_egress={self.observed_egress!r}, "
            f"expected_egress={self.expected_egress!r})"
        )
