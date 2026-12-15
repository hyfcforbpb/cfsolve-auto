"""Async protocol for the native Rust backend.

Production code must never import or start a browser. The native engine owns
all browser interaction; this protocol is the only boundary between Python
orchestration and native work.

Cancellation is best-effort for native blocking work. Python can cancel the
awaiting task, but strict termination of Rust blocking threads requires
native cooperative cancellation, which is not yet implemented.
"""

from __future__ import annotations

from typing import Protocol

from .models import SolveRequest, SolveResult


def resolve_route(backend: NativeBackend, request: SolveRequest) -> SolveRequest:
    """Resolve symbolic routes before cache/singleflight when supported."""
    resolver = getattr(backend, "resolve_route", None)
    return resolver(request) if resolver is not None else request


class NativeBackend(Protocol):
    """Async protocol implemented by the native Rust backend."""

    def resolve_route(self, request: SolveRequest) -> SolveRequest:
        """Resolve symbolic routes before request identity is computed."""
        return request

    async def solve(self, request: SolveRequest) -> SolveResult:
        """Execute a single native solve attempt.

        Implementations must raise :class:`~cfsolve_auto.errors.NetworkError`
        for transient network failures and
        :class:`~cfsolve_auto.errors.RejectedError` for target rejections.
        """
        ...
