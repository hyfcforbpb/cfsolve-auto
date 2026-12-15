"""Exception types for the native-only solver runtime."""

from __future__ import annotations


class SolveError(Exception):
    """Base class for all solver runtime errors."""


class NetworkError(SolveError):
    """A transient network failure; eligible for retry."""


class RejectedError(SolveError):
    """The target rejected the solve; never blind-retried."""


class ClearanceReplayRejected(RejectedError):
    """A single clearance replay still returned an anti-bot challenge.

    The exception intentionally carries only a status and credential-free URL;
    response headers, cookies and challenge markup are not retained.
    """

    def __init__(self, status_code: int, url: str) -> None:
        self.status_code = status_code
        self.url = url
        super().__init__(
            f"clearance replay rejected with HTTP {status_code} at {url}"
        )


class SolveTimeout(SolveError):
    """The overall deadline (queue + backoff + native work) expired."""


class QueueBusy(SolveError):
    """The bounded submission queue is full."""
