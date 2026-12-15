from enum import Enum
import json
from os import PathLike
from typing import Any, Protocol

from ._native import (
    BlockedError,
    Browser,
    CaptureProxy,
    CfSolveError,
    ChallengedError,
    Clearance,
    ConfigError,
    Cookie,
    FetchedPage,
    NetworkError,
    NotChallengedError,
    Options,
    Outcome,
    PageDocument,
    RejectedError,
    SinkError,
    UnsupportedError,
    Widget,
    generate_profile as _generate_profile,
)


class Profile(str, Enum):
    SAFARI_26_IOS = "safari-26-ios"
    CHROME_149_LINUX = "chrome-149-linux"


class SinkProtocol(Protocol):
    def artifact(self, name: str, contents: bytes) -> None: ...
    def progress(self, message: str) -> None: ...


def generate_profile(
    capture_dir: str | PathLike[str],
    output_path: str | PathLike[str] | None = None,
    base_profile: str | dict[str, Any] | None = None,
    worker_fetch_rejected: bool | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build and validate a `(profile, answers)` pair from a capture directory."""
    profile_json, answers_json = _generate_profile(
        capture_dir, output_path, base_profile, worker_fetch_rejected
    )
    return json.loads(profile_json), json.loads(answers_json)


__all__ = [
    "BlockedError",
    "Browser",
    "CaptureProxy",
    "CfSolveError",
    "ChallengedError",
    "Clearance",
    "ConfigError",
    "Cookie",
    "FetchedPage",
    "NetworkError",
    "NotChallengedError",
    "Options",
    "Outcome",
    "PageDocument",
    "Profile",
    "RejectedError",
    "SinkError",
    "SinkProtocol",
    "UnsupportedError",
    "Widget",
    "generate_profile",
]
