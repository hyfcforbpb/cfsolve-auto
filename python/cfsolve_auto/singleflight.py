"""Supervisor-owned sharing of identical asynchronous solve operations."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable

from .errors import SolveTimeout
from .identity import request_key
from .models import SolveRequest, SolveResult


class Singleflight:
    """Deduplicate exact request keys without merging distinct solve inputs.

    The shared task belongs to this supervisor, not to any individual waiter.
    Waiter cancellation therefore cannot cancel native work needed by others.
    ``close`` is the sole owner of shared-task cancellation and cleanup.
    """

    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._inflight: dict[str, asyncio.Task[SolveResult]] = {}
        self._closed = False
        self._close_task: asyncio.Task[None] | None = None

    async def run(
        self,
        request: SolveRequest,
        factory: Callable[[], Awaitable[SolveResult]],
    ) -> SolveResult:
        """Return the result shared by all waiters for an exact request key."""
        key = request_key(request)
        async with self._lock:
            if self._closed:
                raise RuntimeError("singleflight is closed")
            task = self._inflight.get(key)
            if task is None:
                task = asyncio.create_task(factory())
                self._inflight[key] = task
                task.add_done_callback(lambda done, key=key: self._finished(key, done))
        try:
            return await asyncio.wait_for(
                asyncio.shield(task), timeout=request.policy.timeout
            )
        except asyncio.TimeoutError:
            raise SolveTimeout("deadline expired while waiting for shared solve")

    def _finished(self, key: str, task: asyncio.Task[SolveResult]) -> None:
        """Discard completed/failed work, retaining only the identical task."""
        if self._inflight.get(key) is task:
            del self._inflight[key]

    async def close(self) -> None:
        """Cancel outstanding work and shield its one shared cleanup task."""
        async with self._lock:
            if self._close_task is None:
                self._closed = True
                tasks = list(self._inflight.values())
                self._inflight.clear()
                self._close_task = asyncio.create_task(self._cleanup(tasks))
            close_task = self._close_task
        await asyncio.shield(close_task)

    async def _cleanup(self, tasks: list[asyncio.Task[SolveResult]]) -> None:
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
