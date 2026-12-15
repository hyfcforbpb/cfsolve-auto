"""AutoSolver facade: cache, singleflight, scheduling, and lifecycle.

The facade composes :class:`~cfsolve_auto.cache.ClearanceCache`,
:class:`~cfsolve_auto.singleflight.Singleflight`, and
:class:`~cfsolve_auto.scheduler.Scheduler` into a single public API.

Cancellation is best-effort for native blocking work. Python cancels the
awaiting task, but strict termination of Rust blocking threads requires
native cooperative cancellation, which is not yet implemented.
"""

from __future__ import annotations

import asyncio
import time
from typing import Callable, Optional

from urllib.parse import urlsplit

from .backend import NativeBackend, resolve_route
from .cache import ClearanceCache
from .logging import StructuredLogger
from .models import Outcome, RecoveryMetadata, SolveRequest, SolveResult
from .scheduler import Scheduler
from .singleflight import Singleflight


def _target_host(request: SolveRequest) -> str:
    """Extract a log-safe host identifier (no query params, no userinfo)."""
    parts = urlsplit(request.url)
    return (parts.hostname or "").lower()


class AutoSolver:
    """Public facade for native-only Cloudflare solving."""

    def __init__(
        self,
        backend: NativeBackend,
        *,
        cache_ttl: float = 1800.0,
        cache_max_entries: int = 128,
        max_global: int = 16,
        max_host: int = 4,
        max_proxy: int = 4,
        queue_size: int = 64,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._cache = ClearanceCache(
            ttl=cache_ttl, max_entries=cache_max_entries, clock=clock
        )
        self._singleflight = Singleflight()
        self._backend = backend
        self._scheduler = Scheduler(
            backend,
            max_global=max_global,
            max_host=max_host,
            max_proxy=max_proxy,
            queue_size=queue_size,
            clock=clock,
        )
        self._closed = False
        self._close_task: asyncio.Task[None] | None = None
        self._log = StructuredLogger("cfsolve_auto.solver")

    async def solve(self, request: SolveRequest) -> SolveResult:
        """Solve a request, using cache and singleflight for deduplication."""
        if self._closed:
            raise RuntimeError("solver is closed")

        # Resolve named routes before identity is used for cache or singleflight.
        request = resolve_route(self._backend, request)

        # Check cache first.
        cached = await self._cache.get(request)
        if cached is not None:
            self._log.event(
                "cache_hit",
                route_id=request.route.public_id,
                target_host=_target_host(request),
                operation=request.operation,
            )
            return SolveResult(
                outcome=Outcome.CLEARANCE,
                clearance=cached,
                route_id=request.route.public_id,
                user_agent=cached.user_agent,
                profile_content_hash=request.profile_content_hash,
                recovery=RecoveryMetadata(),
            )

        # Singleflight deduplicates concurrent identical requests.
        async def _factory() -> SolveResult:
            result = await self._scheduler.submit(request)
            await self._cache.set(request, result)
            return result

        return await self._singleflight.run(request, _factory)

    async def clear(self) -> None:
        """Remove all cached clearances."""
        await self._cache.clear()

    async def invalidate(self, request: SolveRequest) -> None:
        """Remove the cached clearance for exactly ``request``."""
        await self._cache.invalidate(resolve_route(self._backend, request))

    async def close(self) -> None:
        """Shield one shared task that closes components and clears cache."""
        if self._close_task is None:
            self._closed = True
            self._close_task = asyncio.create_task(self._cleanup())
        await asyncio.shield(self._close_task)

    async def _cleanup(self) -> None:
        await self._singleflight.close()
        await self._scheduler.close()
        await self._cache.clear()
