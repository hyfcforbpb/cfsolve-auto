"""Bounded, asynchronous cache for successful clearance results.

Only immutable :class:`~cfsolve_auto.models.Clearance` objects are stored.
Turnstile tokens and failed solves never enter this cache. Cookie values are
returned only through the existing secret-safe immutable domain models.
"""

from __future__ import annotations

import asyncio
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Callable, Optional

from .identity import request_key
from .models import Clearance, Outcome, SolveRequest, SolveResult


@dataclass(frozen=True)
class _Entry:
    clearance: Clearance
    monotonic_expires_at: float
    wall_expires_at: Optional[float]


class ClearanceCache:
    """An async-safe TTL/LRU cache keyed by exact solve request identity.

    ``clock``/``wall_clock`` are injectable monotonic/wall time callables.
    ``ttl`` is the clearance lifetime in seconds and ``max_entries`` bounds the
    number of independently keyed clearances retained.
    """

    def __init__(
        self,
        ttl: float = 1800.0,
        max_entries: int = 128,
        *,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
    ) -> None:
        if ttl <= 0:
            raise ValueError("ttl must be > 0")
        if max_entries <= 0:
            raise ValueError("max_entries must be > 0")
        self._ttl = ttl
        self._max_entries = max_entries
        self._clock = clock
        self._wall_clock = wall_clock
        self._entries: OrderedDict[str, _Entry] = OrderedDict()
        self._lock = asyncio.Lock()

    async def get(self, request: SolveRequest) -> Optional[Clearance]:
        """Return an unexpired clearance, refreshing its LRU recency."""
        key = request_key(request)
        async with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return None
            if self._clock() >= entry.monotonic_expires_at or (
                entry.wall_expires_at is not None
                and self._wall_clock() >= entry.wall_expires_at
            ):
                del self._entries[key]
                return None
            self._entries.move_to_end(key)
            return entry.clearance

    async def set(self, request: SolveRequest, result: SolveResult) -> None:
        """Cache a successful clearance; silently ignore all other outcomes."""
        if result.outcome != Outcome.CLEARANCE or result.clearance is None:
            return
        monotonic_now = self._clock()
        wall_now = self._wall_clock()
        lifetime = self._ttl
        wall_lifetime: Optional[float] = None
        for cookie in result.clearance.cookies:
            if cookie.max_age is not None:
                lifetime = min(lifetime, cookie.max_age)
            if cookie.expires is not None:
                wall_lifetime = (
                    cookie.expires - wall_now
                    if wall_lifetime is None
                    else min(wall_lifetime, cookie.expires - wall_now)
                )
        if lifetime <= 0 or (
            wall_lifetime is not None and wall_lifetime <= 0
        ):
            return
        if wall_lifetime is not None:
            lifetime = min(lifetime, wall_lifetime)
        key = request_key(request)
        entry = _Entry(
            result.clearance,
            monotonic_now + lifetime,
            wall_now + wall_lifetime if wall_lifetime is not None else None,
        )
        async with self._lock:
            self._entries[key] = entry
            self._entries.move_to_end(key)
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)

    async def invalidate(self, request: SolveRequest) -> None:
        """Remove exactly the clearance associated with ``request``."""
        async with self._lock:
            self._entries.pop(request_key(request), None)

    async def clear(self) -> None:
        """Remove all cached clearances."""
        async with self._lock:
            self._entries.clear()
