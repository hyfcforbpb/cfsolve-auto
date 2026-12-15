"""Tests for the scheduler: concurrency bounds, queue, deadline, and retry."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Optional

import pytest

from cfsolve_auto.errors import NetworkError, QueueBusy, RejectedError, SolveTimeout
from cfsolve_auto.models import (
    Clearance,
    Cookie,
    Outcome,
    RecoveryMetadata,
    RouteIdentity,
    SolvePolicy,
    SolveRequest,
    SolveResult,
)
from cfsolve_auto.scheduler import Scheduler


class FakeClock:
    """Controllable monotonic clock for deterministic deadline tests."""

    def __init__(self) -> None:
        self._now = 0.0

    def __call__(self) -> float:
        return self._now

    def advance(self, seconds: float) -> None:
        self._now += seconds


@dataclass
class FakeBackend:
    """Controllable fake native backend."""

    results: list[SolveResult | Exception]
    delay: float = 0.0
    calls: list[SolveRequest] = field(default_factory=list)
    started: Optional[asyncio.Event] = None
    _active: int = 0
    _max_active: int = 0

    async def solve(self, request: SolveRequest) -> SolveResult:
        self.calls.append(request)
        self._active += 1
        self._max_active = max(self._max_active, self._active)
        if self.started is not None:
            self.started.set()
        try:
            if self.delay > 0:
                await asyncio.sleep(self.delay)
            if not self.results:
                raise RuntimeError("no more fake results")
            result = self.results.pop(0)
            if isinstance(result, Exception):
                raise result
            return result
        finally:
            self._active -= 1


async def _wait_for_pending(scheduler: Scheduler, expected: int, timeout: float = 1.0) -> None:
    """Bounded event-loop condition wait for scheduler._pending to reach expected."""
    loop = asyncio.get_event_loop()
    deadline = loop.time() + timeout
    while scheduler._pending != expected:
        if loop.time() > deadline:
            raise TimeoutError(f"scheduler._pending={scheduler._pending}, expected {expected}")
        await asyncio.sleep(0)


def _request(
    route: Optional[RouteIdentity] = None,
    timeout: float = 90.0,
    attempts: int = 3,
) -> SolveRequest:
    return SolveRequest(
        operation="clearance",
        url="https://example.com",
        route=route or RouteIdentity.direct(),
        policy=SolvePolicy(timeout=timeout, attempts=attempts),
    )


def _clearance_result() -> SolveResult:
    return SolveResult(
        outcome=Outcome.CLEARANCE,
        clearance=Clearance(cookies=(Cookie(name="cf", value="secret"),), user_agent="UA"),
        route_id="abc",
        user_agent="UA",
        profile_content_hash="hash",
        recovery=RecoveryMetadata(),
    )


# --- Concurrency tests (event-controlled, not wall-time inferred) ---


@pytest.mark.asyncio
async def test_scheduler_enforces_global_concurrency() -> None:
    backend = FakeBackend(results=[_clearance_result() for _ in range(4)], delay=0.05)
    scheduler = Scheduler(backend=backend, max_global=2, max_host=10, max_proxy=10)
    requests = [_request() for _ in range(4)]
    results = await asyncio.gather(*(scheduler.submit(r) for r in requests))
    assert len(results) == 4
    assert backend._max_active <= 2


@pytest.mark.asyncio
async def test_scheduler_enforces_host_concurrency() -> None:
    backend = FakeBackend(results=[_clearance_result() for _ in range(4)], delay=0.05)
    scheduler = Scheduler(backend=backend, max_global=10, max_host=1, max_proxy=10)
    requests = [_request() for _ in range(4)]
    results = await asyncio.gather(*(scheduler.submit(r) for r in requests))
    assert len(results) == 4
    assert backend._max_active <= 1


@pytest.mark.asyncio
async def test_scheduler_enforces_proxy_concurrency() -> None:
    route = RouteIdentity.proxy("http://proxy.example.com:8080")
    backend = FakeBackend(results=[_clearance_result() for _ in range(4)], delay=0.05)
    scheduler = Scheduler(backend=backend, max_global=10, max_host=10, max_proxy=1)
    requests = [_request(route=route) for _ in range(4)]
    results = await asyncio.gather(*(scheduler.submit(r) for r in requests))
    assert len(results) == 4
    assert backend._max_active <= 1


@pytest.mark.asyncio
async def test_scheduler_removes_idle_keyed_semaphores() -> None:
    route = RouteIdentity.proxy("http://proxy.example.com:8080")
    backend = FakeBackend(results=[_clearance_result()])
    scheduler = Scheduler(backend=backend)

    await scheduler.submit(_request(route=route))

    assert scheduler._host_sems == {}
    assert scheduler._proxy_sems == {}


@pytest.mark.asyncio
@pytest.mark.parametrize("limiter", ["host", "proxy"])
async def test_keyed_semaphore_cleanup_preserves_limit_with_waiters(limiter: str) -> None:
    """Entries must live until both the holder and all waiters have finished."""
    route = (
        RouteIdentity.proxy("http://proxy.example.com:8080")
        if limiter == "proxy"
        else RouteIdentity.direct()
    )
    backend = FakeBackend(results=[_clearance_result() for _ in range(3)], delay=0.05)
    limits = {"max_global": 3, "max_host": 10, "max_proxy": 10}
    limits[f"max_{limiter}"] = 1
    scheduler = Scheduler(backend=backend, **limits)
    tasks = [asyncio.create_task(scheduler.submit(_request(route=route))) for _ in range(3)]

    await _wait_for_pending(scheduler, 2)
    await asyncio.gather(*tasks)

    assert backend._max_active == 1
    assert scheduler._host_sems == {}
    assert scheduler._proxy_sems == {}


@pytest.mark.asyncio
async def test_scheduler_removes_keyed_semaphores_after_failure() -> None:
    backend = FakeBackend(results=[RejectedError("rejected")])
    scheduler = Scheduler(backend=backend)

    with pytest.raises(RejectedError):
        await scheduler.submit(_request())

    assert scheduler._host_sems == {}
    assert scheduler._proxy_sems == {}


# --- Queue tests ---


@pytest.mark.asyncio
async def test_scheduler_bounded_queue_raises_queue_busy() -> None:
    started = asyncio.Event()
    backend = FakeBackend(
        results=[_clearance_result(), _clearance_result()], delay=0.2, started=started
    )
    scheduler = Scheduler(
        backend=backend, max_global=1, max_host=10, max_proxy=10, queue_size=1
    )
    req1 = _request()
    req2 = _request()
    req3 = _request()
    task1 = asyncio.create_task(scheduler.submit(req1))
    await started.wait()
    task2 = asyncio.create_task(scheduler.submit(req2))
    await _wait_for_pending(scheduler, 1)
    with pytest.raises(QueueBusy):
        await scheduler.submit(req3)
    await task1
    await task2


@pytest.mark.asyncio
async def test_scheduler_cancellation_releases_queue_capacity() -> None:
    """Cancellation while waiting for semaphores must not leak queue slots."""
    started = asyncio.Event()
    backend = FakeBackend(results=[_clearance_result()], delay=0.2, started=started)
    scheduler = Scheduler(
        backend=backend, max_global=1, max_host=10, max_proxy=10, queue_size=1
    )
    req1 = _request()
    task1 = asyncio.create_task(scheduler.submit(req1))
    await started.wait()

    # req2 enters the queue (pending=1), then gets cancelled.
    req2 = _request()
    task2 = asyncio.create_task(scheduler.submit(req2))
    await _wait_for_pending(scheduler, 1)
    task2.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task2
    await _wait_for_pending(scheduler, 0)

    # Queue should have capacity again — req3 must not raise QueueBusy.
    req3 = _request()
    task3 = asyncio.create_task(scheduler.submit(req3))
    await _wait_for_pending(scheduler, 1)
    # If we get here without QueueBusy, the fix works.
    task3.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task3

    task1.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task1

    assert scheduler._host_sems == {}
    assert scheduler._proxy_sems == {}


# --- Deadline tests ---


@pytest.mark.asyncio
async def test_scheduler_deadline_includes_queue_time() -> None:
    clock = FakeClock()
    backend = FakeBackend(results=[_clearance_result()], delay=0.2)
    scheduler = Scheduler(
        backend=backend, max_global=1, max_host=10, max_proxy=10, clock=clock
    )
    req1 = _request(timeout=90.0)
    req2 = _request(timeout=0.1)
    task1 = asyncio.create_task(scheduler.submit(req1))
    await asyncio.sleep(0.01)
    task2 = asyncio.create_task(scheduler.submit(req2))
    await asyncio.sleep(0.01)
    clock.advance(0.2)
    with pytest.raises(SolveTimeout):
        await task2
    await task1


@pytest.mark.asyncio
async def test_scheduler_native_call_deadline_expiry() -> None:
    """Native call that exceeds the deadline raises SolveTimeout."""
    clock = FakeClock()
    backend = FakeBackend(results=[_clearance_result()], delay=10.0)
    scheduler = Scheduler(
        backend=backend, max_global=1, max_host=10, max_proxy=10, clock=clock
    )
    req = _request(timeout=0.05)
    with pytest.raises(SolveTimeout):
        await scheduler.submit(req)


@pytest.mark.asyncio
async def test_scheduler_backoff_deadline_expiry() -> None:
    """If deadline expires during backoff, no further native attempt occurs."""
    clock = FakeClock()
    backend = FakeBackend(
        results=[NetworkError("fail"), NetworkError("fail"), _clearance_result()]
    )
    scheduler = Scheduler(
        backend=backend, max_global=1, max_host=10, max_proxy=10, clock=clock
    )
    req = _request(timeout=0.3)

    async def _advance_clock_during_backoff() -> None:
        # Wait long enough for the first attempt to fail and backoff to start.
        await asyncio.sleep(0.05)
        # Advance clock past the deadline.
        clock.advance(1.0)

    advancer = asyncio.create_task(_advance_clock_during_backoff())
    with pytest.raises(SolveTimeout):
        await scheduler.submit(req)
    await advancer
    # Only the first attempt should have happened; no second native call.
    assert len(backend.calls) == 1


# --- Retry tests ---


@pytest.mark.asyncio
async def test_scheduler_retries_network_error_max_3_attempts() -> None:
    backend = FakeBackend(
        results=[NetworkError("fail"), NetworkError("fail"), _clearance_result()]
    )
    scheduler = Scheduler(backend=backend, max_global=1, max_host=10, max_proxy=10)
    result = await scheduler.submit(_request())
    assert result.outcome == Outcome.CLEARANCE
    assert len(backend.calls) == 3


@pytest.mark.asyncio
async def test_scheduler_does_not_retry_rejected_error() -> None:
    backend = FakeBackend(results=[RejectedError("rejected")])
    scheduler = Scheduler(backend=backend, max_global=1, max_host=10, max_proxy=10)
    with pytest.raises(RejectedError):
        await scheduler.submit(_request())
    assert len(backend.calls) == 1


@pytest.mark.asyncio
async def test_scheduler_raises_after_3_network_failures() -> None:
    backend = FakeBackend(
        results=[NetworkError("fail"), NetworkError("fail"), NetworkError("fail")]
    )
    scheduler = Scheduler(backend=backend, max_global=1, max_host=10, max_proxy=10)
    with pytest.raises(NetworkError):
        await scheduler.submit(_request())
    assert len(backend.calls) == 3


@pytest.mark.asyncio
async def test_scheduler_honors_policy_attempts_1() -> None:
    """SolvePolicy(attempts=1) means only 1 native call, no retries."""
    backend = FakeBackend(results=[NetworkError("fail")])
    scheduler = Scheduler(backend=backend, max_global=1, max_host=10, max_proxy=10)
    with pytest.raises(NetworkError):
        await scheduler.submit(_request(attempts=1))
    assert len(backend.calls) == 1


@pytest.mark.asyncio
async def test_scheduler_honors_policy_attempts_2() -> None:
    """SolvePolicy(attempts=2) means at most 2 native calls."""
    backend = FakeBackend(
        results=[NetworkError("fail"), NetworkError("fail"), _clearance_result()]
    )
    scheduler = Scheduler(backend=backend, max_global=1, max_host=10, max_proxy=10)
    with pytest.raises(NetworkError):
        await scheduler.submit(_request(attempts=2))
    assert len(backend.calls) == 2


@pytest.mark.asyncio
async def test_scheduler_uses_same_route_per_call() -> None:
    route = RouteIdentity.proxy("http://proxy.example.com:8080")
    backend = FakeBackend(
        results=[NetworkError("fail"), _clearance_result()]
    )
    scheduler = Scheduler(backend=backend, max_global=1, max_host=10, max_proxy=10)
    result = await scheduler.submit(_request(route=route))
    assert result.outcome == Outcome.CLEARANCE
    assert len(backend.calls) == 2
    assert backend.calls[0].route.public_id == route.public_id
    assert backend.calls[1].route.public_id == route.public_id


# --- Recovery metadata ---


@pytest.mark.asyncio
async def test_scheduler_result_includes_recovery_metadata() -> None:
    """Every returned SolveResult must expose a recovery attribute."""
    backend = FakeBackend(results=[_clearance_result()])
    scheduler = Scheduler(backend=backend, max_global=1, max_host=10, max_proxy=10)
    result = await scheduler.submit(_request())
    assert hasattr(result, "recovery")
    assert result.recovery is not None


# --- Close tests ---


@pytest.mark.asyncio
async def test_scheduler_close_is_idempotent() -> None:
    backend = FakeBackend(results=[_clearance_result()])
    scheduler = Scheduler(backend=backend, max_global=1, max_host=10, max_proxy=10)
    await scheduler.close()
    await scheduler.close()
    with pytest.raises(RuntimeError, match="closed"):
        await scheduler.submit(_request())
