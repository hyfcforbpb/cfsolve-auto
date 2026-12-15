"""Native resource namespace for cfsolve-auto.

This package holds the compiled native extension (``_native``) and its
associated profile resources.  It is the *only* import path that production
code should use to reach the Rust engine — the upstream ``cfsolve`` package
is not required at runtime.

The native extension is built by Maturin from ``bindings/python/`` and
placed here at install/build time.  The pure-Python resources (profiles,
type stubs) are always present.
"""

from __future__ import annotations

from enum import Enum
import json
from os import PathLike
from typing import Any, Protocol

# The compiled extension is expected to be importable as
# ``cfsolve_auto_native._native`` after ``maturin build`` / ``pip install``.
# During pure-Python development (no Rust toolchain) the import will fail;
# callers should handle ImportError gracefully.
try:
    from ._native import (  # type: ignore[import-untyped]
        BlockedError,
        Browser,
        CaptureProxy,
        CfSolveError,
        ChallengedError,
        Clearance,
        ConfigError,
        Cookie,
        FetchedPage,
        GetResponse,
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

    _NATIVE_AVAILABLE = True
except ImportError:
    _NATIVE_AVAILABLE = False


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
    """Build and validate a ``(profile, answers)`` pair from a capture directory."""
    if not _NATIVE_AVAILABLE:
        raise ImportError(
            "native extension is not available; build with maturin first"
        )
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
    "GetResponse",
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
