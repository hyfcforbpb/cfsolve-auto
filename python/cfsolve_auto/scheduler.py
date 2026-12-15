"""Scheduler: concurrency bounds, bounded queue, deadline, and retry.

The scheduler owns semaphores for global/host/proxy concurrency, a bounded
submission queue, overall deadline enforcement (queue + backoff + native
work), and network-only retry with a maximum of 3 total attempts.

Cancellation is best-effort for native blocking work. Python cancels the
awaiting task, but strict termination of Rust blocking threads requires
native cooperative cancellation, which is not yet implemented.
"""

from __future__ import annotations

import asyncio
import time
from typing import Callable, Optional
from urllib.parse import urlsplit

from .backend import NativeBackend
from .errors import NetworkError, QueueBusy, SolveTimeout
from .logging import StructuredLogger
from .models import SolveRequest, SolveResult

_MAX_ATTEMPTS = 3
_BACKOFF_BASE = 0.5


def _host_key(request: SolveRequest) -> str:
    """Extract a concurrency key for the target host."""
    parts = urlsplit(request.url)
    return (parts.hostname or "").lower()


def _target_host(request: SolveRequest) -> str:
    """Extract a log-safe host identifier (no query params, no userinfo)."""
    parts = urlsplit(request.url)
    return (parts.hostname or "").lower()


def _proxy_key(request: SolveRequest) -> str:
    """Extract a concurrency key for the route's proxy (or direct)."""
    return request.route.public_id


class Scheduler:
    """Bounded, deadline-aware, retrying scheduler for native solve calls."""

    def __init__(
        self,
        backend: NativeBackend,
        *,
        max_global: int = 16,
        max_host: int = 4,
        max_proxy: int = 4,
        queue_size: int = 64,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_global <= 0 or max_host <= 0 or max_proxy <= 0:
            raise ValueError("concurrency limits must be > 0")
        if queue_size <= 0:
            raise ValueError("queue_size must be > 0")
        self._backend = backend
        self._max_global = max_global
        self._max_host = max_host
        self._max_proxy = max_proxy
        self._queue_size = queue_size
        self._clock = clock
        self._global_sem = asyncio.Semaphore(max_global)
        self._host_sems: dict[str, asyncio.Semaphore] = {}
        self._proxy_sems: dict[str, asyncio.Semaphore] = {}
        self._host_sem_refs: dict[str, int] = {}
        self._proxy_sem_refs: dict[str, int] = {}
        self._sem_lock = asyncio.Lock()
        self._pending = 0
        self._pending_lock = asyncio.Lock()
        self._closed = False
        self._log = StructuredLogger("cfsolve_auto.scheduler")

    async def _host_sem(self, key: str) -> asyncio.Semaphore:
        async with self._sem_lock:
            sem = self._host_sems.get(key)
            if sem is None:
                sem = asyncio.Semaphore(self._max_host)
                self._host_sems[key] = sem
            # Count both holders and waiters before semaphore acquisition.
            self._host_sem_refs[key] = self._host_sem_refs.get(key, 0) + 1
            return sem

    async def _proxy_sem(self, key: str) -> asyncio.Semaphore:
        async with self._sem_lock:
            sem = self._proxy_sems.get(key)
            if sem is None:
                sem = asyncio.Semaphore(self._max_proxy)
                self._proxy_sems[key] = sem
            self._proxy_sem_refs[key] = self._proxy_sem_refs.get(key, 0) + 1
            return sem

    @staticmethod
    def _release_sem_ref(
        semaphores: dict[str, asyncio.Semaphore],
        references: dict[str, int],
        key: str,
        sem: asyncio.Semaphore,
    ) -> None:
        """Drop one holder/waiter reference; delete only the identical idle entry."""
        remaining = references[key] - 1
        if remaining:
            references[key] = remaining
            return
        del references[key]
        if semaphores.get(key) is sem:
            del semaphores[key]

    async def submit(self, request: SolveRequest) -> SolveResult:
        """Submit a solve request, enforcing queue, deadline, and retry."""
        if self._closed:
            raise RuntimeError("scheduler is closed")

        # Bounded queue: reject immediately if full. The queue counts items
        # waiting for a concurrency slot, not items actively running.
        async with self._pending_lock:
            if self._pending >= self._queue_size:
                raise QueueBusy("submission queue is full")
            self._pending += 1

        # Use a mutable flag so _run_with_deadline can signal that it has
        # already decremented _pending (after acquiring semaphores). The
        # outer finally decrements only if the inner code did not.
        state = {"dequeued": False}
        host_key = _host_key(request)
        proxy_key = _proxy_key(request)
        host_sem: Optional[asyncio.Semaphore] = None
        proxy_sem: Optional[asyncio.Semaphore] = None
        try:
            deadline = self._clock() + request.policy.timeout
            host_sem = await self._host_sem(host_key)
            proxy_sem = await self._proxy_sem(proxy_key)
            return await self._run_with_deadline(
                request, deadline, state, host_sem, proxy_sem
            )
        finally:
            if not state["dequeued"]:
                async with self._pending_lock:
                    self._pending -= 1
            # Actual semaphore slots are released by _run_with_deadline first.
            # Only then may the final holder/waiter remove the keyed entries.
            async with self._sem_lock:
                if proxy_sem is not None:
                    self._release_sem_ref(
                        self._proxy_sems,
                        self._proxy_sem_refs,
                        proxy_key,
                        proxy_sem,
                    )
                if host_sem is not None:
                    self._release_sem_ref(
                        self._host_sems,
                        self._host_sem_refs,
                        host_key,
                        host_sem,
                    )

    async def _run_with_deadline(
        self,
        request: SolveRequest,
        deadline: float,
        state: dict[str, bool],
        host_sem: asyncio.Semaphore,
        proxy_sem: asyncio.Semaphore,
    ) -> SolveResult:
        """Acquire semaphores and run attempts within the overall deadline."""
        # Acquire semaphores with remaining deadline. Once acquired, the
        # request leaves the queue and enters active execution.
        await self._acquire_with_deadline(
            [self._global_sem, host_sem, proxy_sem], deadline
        )

        try:
            # Leaving the queue: decrement pending now that we hold slots.
            async with self._pending_lock:
                self._pending -= 1
            state["dequeued"] = True
            return await self._attempts(request, deadline)
        finally:
            proxy_sem.release()
            host_sem.release()
            self._global_sem.release()

    async def _acquire_with_deadline(
        self, semaphores: list[asyncio.Semaphore], deadline: float
    ) -> None:
        """Acquire semaphores in order, respecting the overall deadline."""
        acquired: list[asyncio.Semaphore] = []
        try:
            for sem in semaphores:
                remaining = deadline - self._clock()
                if remaining <= 0:
                    raise SolveTimeout("deadline expired while waiting for slot")
                await asyncio.wait_for(sem.acquire(), timeout=remaining)
                acquired.append(sem)
        except asyncio.TimeoutError:
            for sem in reversed(acquired):
                sem.release()
            raise SolveTimeout("deadline expired while waiting for slot")
        except BaseException:
            for sem in reversed(acquired):
                sem.release()
            raise

    async def _attempts(
        self, request: SolveRequest, deadline: float
    ) -> SolveResult:
        """Run up to min(policy.attempts, 3) attempts, retrying only NetworkError."""
        max_attempts = min(request.policy.attempts, _MAX_ATTEMPTS)
        last_error: Optional[NetworkError] = None
        for attempt in range(1, max_attempts + 1):
            remaining = deadline - self._clock()
            if remaining <= 0:
                raise SolveTimeout("deadline expired before attempt")
            self._log.event(
                "solve_attempt",
                route_id=request.route.public_id,
                target_host=_target_host(request),
                attempt=attempt,
                operation=request.operation,
            )
            try:
                result = await asyncio.wait_for(
                    self._backend.solve(request), timeout=remaining
                )
                self._log.event(
                    "solve_finished",
                    route_id=request.route.public_id,
                    attempt=attempt,
                    outcome=result.outcome.value,
                )
                return result
            except NetworkError as exc:
                last_error = exc
                self._log.event(
                    "solve_retry",
                    route_id=request.route.public_id,
                    attempt=attempt,
                    error_type="NetworkError",
                )
                if attempt < max_attempts:
                    backoff = _BACKOFF_BASE * (2 ** (attempt - 1))
                    await self._deadline_sleep(backoff, deadline)
            except asyncio.TimeoutError:
                raise SolveTimeout("native call exceeded deadline")
        assert last_error is not None
        raise last_error

    async def _deadline_sleep(self, duration: float, deadline: float) -> None:
        """Sleep for ``duration`` seconds, but wake early if deadline expires.

        Uses small real-time intervals to periodically check the injected
        clock, ensuring that fake-clock advancement in tests is respected.
        """
        end = self._clock() + duration
        while True:
            remaining = deadline - self._clock()
            if remaining <= 0:
                raise SolveTimeout("deadline expired during backoff")
            sleep_remaining = end - self._clock()
            if sleep_remaining <= 0:
                return
            # Sleep in small increments so fake-clock advances are noticed.
            interval = min(sleep_remaining, remaining, 0.05)
            await asyncio.sleep(interval)

    async def close(self) -> None:
        """Mark the scheduler closed. Idempotent."""
        self._closed = True
