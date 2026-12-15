"""Authorized target registry loader with strict validation."""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Tuple
from urllib.parse import urlparse

from tools.profile_lab.models import AcceptanceOracle, Authorization, Target

SUPPORTED_CHALLENGE_TYPES = frozenset({"turnstile", "challenge", "jsl"})


def _parse_iso_utc(value: str) -> datetime:
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _validate_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise ValueError(f"url must use https: {url!r}")
    if parsed.username or parsed.password:
        raise ValueError(f"url must not contain credentials: {url!r}")
    if not parsed.hostname:
        raise ValueError(f"url must have a hostname: {url!r}")


def _validate_authorization(auth: dict) -> Authorization:
    for key in ("owner", "ticket", "expires_at"):
        if key not in auth:
            raise ValueError(f"authorization missing required field: {key}")
    expires = _parse_iso_utc(auth["expires_at"])
    if expires <= datetime.now(tz=timezone.utc):
        raise ValueError(f"authorization expired at {auth['expires_at']}")
    return Authorization(
        owner=auth["owner"],
        ticket=auth["ticket"],
        expires_at=auth["expires_at"],
    )


def _validate_oracle(oracle: dict) -> AcceptanceOracle:
    if "kind" not in oracle:
        raise ValueError("acceptance_oracle missing required field: kind")
    if "name" not in oracle:
        raise ValueError("acceptance_oracle missing required field: name")
    if oracle["kind"] not in ("cookie", "token"):
        raise ValueError(f"acceptance_oracle kind must be cookie or token: {oracle['kind']!r}")
    return AcceptanceOracle(
        kind=oracle["kind"],
        name=oracle["name"],
        secret=oracle.get("secret", True),
    )


def _validate_target(raw: dict) -> Target:
    if "id" not in raw:
        raise ValueError("target missing required field: id")
    if "url" not in raw:
        raise ValueError("target missing required field: url")
    if "challenge_type" not in raw:
        raise ValueError("target missing required field: challenge_type")
    if "authorization" not in raw:
        raise ValueError("target missing required field: authorization")
    if "acceptance_oracle" not in raw:
        raise ValueError("target missing required field: acceptance_oracle")

    _validate_url(raw["url"])
    if raw.get("egress_observation_url") is not None:
        _validate_url(raw["egress_observation_url"])
    if raw.get("upstream_proxy") is not None:
        proxy = urlparse(raw["upstream_proxy"])
        if proxy.scheme not in {"http", "https", "socks5", "socks5h"} or not proxy.hostname:
            raise ValueError("upstream_proxy must be a valid HTTP(S) or SOCKS proxy URL")

    if raw["challenge_type"] not in SUPPORTED_CHALLENGE_TYPES:
        raise ValueError(
            f"unsupported challenge_type: {raw['challenge_type']!r}; "
            f"supported: {sorted(SUPPORTED_CHALLENGE_TYPES)}"
        )

    auth = _validate_authorization(raw["authorization"])
    oracle = _validate_oracle(raw["acceptance_oracle"])
    expected_egress = raw.get("expected_egress")
    if expected_egress is not None:
        expected_egress = str(ipaddress.ip_address(expected_egress))

    return Target(
        id=raw["id"],
        url=raw["url"],
        challenge_type=raw["challenge_type"],
        authorization=auth,
        acceptance_oracle=oracle,
        expected_egress=raw.get("expected_egress"),
        egress_observation_url=raw.get("egress_observation_url"),
        upstream_proxy=raw.get("upstream_proxy"),
    )


@dataclass(frozen=True)
class TargetRegistry:
    """Immutable registry of authorized targets."""

    targets: Tuple[Target, ...]

    @classmethod
    def load(cls, path: Path | str) -> "TargetRegistry":
        """Load and validate a target registry from a JSON file."""
        path = Path(path)
        data = json.loads(path.read_text(encoding="utf-8"))

        if "targets" not in data:
            raise ValueError("registry missing required field: targets")

        raw_targets = data["targets"]
        if not isinstance(raw_targets, list):
            raise ValueError("targets must be a list")

        seen_ids: set[str] = set()
        targets: list[Target] = []
        for raw in raw_targets:
            target = _validate_target(raw)
            if target.id in seen_ids:
                raise ValueError(f"duplicate target id: {target.id!r}")
            seen_ids.add(target.id)
            targets.append(target)

        return cls(targets=tuple(targets))

    def to_manifest(self) -> dict:
        """Serialize to a manifest dict with secret fields excluded."""
        return {
            "targets": [
                {
                    "id": t.id,
                    "url": t.url,
                    "challenge_type": t.challenge_type,
                    "authorization": {
                        "owner": t.authorization.owner,
                        "ticket": t.authorization.ticket,
                        "expires_at": t.authorization.expires_at,
                    },
                    "acceptance_oracle": {
                        "kind": t.acceptance_oracle.kind,
                    },
                    "expected_egress": t.expected_egress,
                }
                for t in self.targets
            ]
        }

    def __repr__(self) -> str:
        return f"TargetRegistry(targets={self.targets!r})"
