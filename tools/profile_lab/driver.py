"""Async maintenance-only browser boundary; no eager browser dependency."""

from __future__ import annotations

import importlib
from dataclasses import dataclass, field
from typing import Mapping, Protocol, runtime_checkable

from tools.profile_lab.models import AcceptanceOracle


class DriverCapabilityError(RuntimeError):
    """The optional maintenance browser capability is not installed."""


@dataclass(frozen=True, repr=False)
class BrowserObservation:
    """Raw observations confined to the driver/runner boundary."""

    http_status: int | None
    challenge_observed: bool
    challenge_type: str | None
    html: str = field(default="", repr=False)
    cookies: Mapping[str, str] = field(default_factory=dict, repr=False)
    tokens: Mapping[str, str] = field(default_factory=dict, repr=False)
    proxy_url: str | None = field(default=None, repr=False)
    artifacts: Mapping[str, bytes] = field(default_factory=dict, repr=False)
    accepted_http_status: int | None = None
    accepted_body_nonempty: bool = False
    accepted_url: str | None = field(default=None, repr=False)

    def __repr__(self) -> str:
        return (
            "BrowserObservation("
            f"http_status={self.http_status!r}, "
            f"challenge_observed={self.challenge_observed!r}, "
            f"challenge_type={self.challenge_type!r}, "
            "html=[REDACTED], cookies=[REDACTED], tokens=[REDACTED], "
            "proxy_url=[REDACTED], artifacts=[REDACTED])"
        )


@runtime_checkable
class CaptureProxy(Protocol):
    async def observe_egress(self) -> str | None:
        """Return the egress actually observed by the capture proxy."""
        ...

    async def close(self) -> None:
        """Release proxy resources, including on failed captures."""
        ...


@runtime_checkable
class BrowserDriver(Protocol):
    async def start(self) -> None:
        ...

    async def navigate(self, url: str) -> None:
        ...

    async def observe(self) -> BrowserObservation:
        ...

    async def run_acceptance_oracle(self, oracle: AcceptanceOracle) -> bool:
        ...

    async def run_negative_control(self) -> bool:
        ...

    async def close(self) -> None:
        ...


def create_playwright_driver(**options: object) -> BrowserDriver:
    """Load the optional driver only when maintenance explicitly requests it."""
    try:
        module = importlib.import_module("tools.profile_lab.playwright_driver")
    except ModuleNotFoundError as error:
        if error.name not in {"playwright", "tools.profile_lab.playwright_driver"}:
            raise
        raise DriverCapabilityError(
            "Browser capture requires the optional Playwright maintenance driver; "
            "install and configure it explicitly. Production capture is unavailable."
        ) from None
    return module.create_driver(**options)
