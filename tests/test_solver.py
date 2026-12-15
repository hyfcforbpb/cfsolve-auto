"""Tests for the AutoSolver facade."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Optional

import pytest

from cfsolve_auto.errors import NetworkError, RejectedError, SolveTimeout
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
from cfsolve_auto.solver import AutoSolver


def test_auto_solver_is_public_package_export() -> None:
    """Wheel users must be able to import the solver facade from the package."""
    from cfsolve_auto import AutoSolver as PublicAutoSolver

    assert PublicAutoSolver is AutoSolver


@dataclass
class FakeBackend:
    results: list[SolveResult | Exception]
    delay: float = 0.0
    calls: list[SolveRequest] = field(default_factory=list)

    async def solve(self, request: SolveRequest) -> SolveResult:
        self.calls.append(request)
        if self.delay > 0:
            await asyncio.sleep(self.delay)
        if not self.results:
            raise RuntimeError("no more fake results")
        result = self.results.pop(0)
        if isinstance(result, Exception):
            raise result
        return result


def _request(
    route: Optional[RouteIdentity] = None, *, timeout: float = 90.0
) -> SolveRequest:
    return SolveRequest(
        operation="clearance",
        url="https://example.com",
        route=route or RouteIdentity.direct(),
        policy=SolvePolicy(timeout=timeout, attempts=3),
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


@pytest.mark.asyncio
async def test_solve_returns_route_metadata() -> None:
    backend = FakeBackend(results=[_clearance_result()])
    solver = AutoSolver(backend=backend)
    result = await solver.solve(_request())
    assert result.outcome == Outcome.CLEARANCE
    assert result.route_id == "abc"
    assert result.user_agent == "UA"
    assert result.profile_content_hash == "hash"


@pytest.mark.asyncio
async def test_solve_returns_recovery_metadata_on_native_result() -> None:
    """Native (non-cached) results must expose recovery metadata."""
    backend = FakeBackend(results=[_clearance_result()])
    solver = AutoSolver(backend=backend)
    result = await solver.solve(_request())
    assert hasattr(result, "recovery")
    assert result.recovery is not None


@pytest.mark.asyncio
async def test_solve_returns_recovery_metadata_on_cached_result() -> None:
    """Cached results must also expose recovery metadata."""
    backend = FakeBackend(results=[_clearance_result()])
    solver = AutoSolver(backend=backend)
    req = _request()
    await solver.solve(req)
    result = await solver.solve(req)  # cache hit
    assert hasattr(result, "recovery")
    assert result.recovery is not None


@pytest.mark.asyncio
async def test_solve_uses_cache_for_identical_requests() -> None:
    backend = FakeBackend(results=[_clearance_result()])
    solver = AutoSolver(backend=backend)
    req = _request()
    result1 = await solver.solve(req)
    result2 = await solver.solve(req)
    assert result1.outcome == Outcome.CLEARANCE
    assert result2.outcome == Outcome.CLEARANCE
    assert len(backend.calls) == 1


@pytest.mark.asyncio
async def test_solve_does_not_cache_token_results() -> None:
    token_result = SolveResult(
        outcome=Outcome.TOKEN,
        token="secret-token",
        route_id="abc",
        user_agent="UA",
        profile_content_hash="hash",
        recovery=RecoveryMetadata(),
    )
    backend = FakeBackend(results=[token_result, token_result])
    solver = AutoSolver(backend=backend)
    req = _request()
    await solver.solve(req)
    await solver.solve(req)
    assert len(backend.calls) == 2


@pytest.mark.asyncio
async def test_clear_empties_cache() -> None:
    backend = FakeBackend(results=[_clearance_result(), _clearance_result()])
    solver = AutoSolver(backend=backend)
    req = _request()
    await solver.solve(req)
    await solver.clear()
    await solver.solve(req)
    assert len(backend.calls) == 2


@pytest.mark.asyncio
async def test_invalidate_removes_specific_entry() -> None:
    backend = FakeBackend(results=[_clearance_result(), _clearance_result()])
    solver = AutoSolver(backend=backend)
    req = _request()
    await solver.solve(req)
    await solver.invalidate(req)
    await solver.solve(req)
    assert len(backend.calls) == 2


@pytest.mark.asyncio
async def test_close_is_idempotent() -> None:
    backend = FakeBackend(results=[_clearance_result()])
    solver = AutoSolver(backend=backend)
    await solver.close()
    await solver.close()
    with pytest.raises(RuntimeError, match="closed"):
        await solver.solve(_request())


@pytest.mark.asyncio
async def test_close_clears_cache() -> None:
    """close() must clear the clearance cache as part of cleanup."""
    backend = FakeBackend(results=[_clearance_result(), _clearance_result()])
    solver = AutoSolver(backend=backend)
    req = _request()
    await solver.solve(req)
    # Verify cache is populated.
    assert len(backend.calls) == 1
    await solver.close()
    # After close, cache should be empty. We can't call solve() anymore,
    # but we can verify via the internal cache.
    cached = await solver._cache.get(req)
    assert cached is None


@pytest.mark.asyncio
async def test_solve_propagates_network_error_after_retries() -> None:
    backend = FakeBackend(
        results=[NetworkError("fail"), NetworkError("fail"), NetworkError("fail")]
    )
    solver = AutoSolver(backend=backend)
    with pytest.raises(NetworkError):
        await solver.solve(_request())
    assert len(backend.calls) == 3


@pytest.mark.asyncio
async def test_solve_does_not_retry_rejected_error() -> None:
    backend = FakeBackend(results=[RejectedError("rejected")])
    solver = AutoSolver(backend=backend)
    with pytest.raises(RejectedError):
        await solver.solve(_request())
    assert len(backend.calls) == 1


@pytest.mark.asyncio
async def test_solve_shares_concurrent_identical_requests() -> None:
    backend = FakeBackend(results=[_clearance_result()], delay=0.05)
    solver = AutoSolver(backend=backend)
    req = _request()
    results = await asyncio.gather(solver.solve(req), solver.solve(req))
    assert results[0].outcome == Outcome.CLEARANCE
    assert results[1].outcome == Outcome.CLEARANCE
    assert len(backend.calls) == 1


@pytest.mark.asyncio
async def test_solve_waiter_cancellation_does_not_cancel_shared_work() -> None:
    """Cancelling one waiter must not cancel the shared native work."""
    backend = FakeBackend(results=[_clearance_result()], delay=0.1)
    solver = AutoSolver(backend=backend)
    req = _request()
    task1 = asyncio.create_task(solver.solve(req))
    task2 = asyncio.create_task(solver.solve(req))
    await asyncio.sleep(0.01)
    task1.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task1
    # task2 should still get the result.
    result = await task2
    assert result.outcome == Outcome.CLEARANCE
    assert len(backend.calls) == 1


@pytest.mark.asyncio
async def test_short_waiter_uses_own_deadline_without_cancelling_shared_backend() -> None:
    """A later short request must not inherit the first request's deadline."""

    class ControlledBackend:
        def __init__(self) -> None:
            self.calls: list[SolveRequest] = []
            self.started = asyncio.Event()
            self.release = asyncio.Event()
            self.cancelled = asyncio.Event()

        async def solve(self, request: SolveRequest) -> SolveResult:
            self.calls.append(request)
            self.started.set()
            try:
                await self.release.wait()
            except asyncio.CancelledError:
                self.cancelled.set()
                raise
            return _clearance_result()

    backend = ControlledBackend()
    solver = AutoSolver(backend=backend)
    long_waiter = asyncio.create_task(solver.solve(_request(timeout=5.0)))
    await asyncio.wait_for(backend.started.wait(), timeout=1.0)
    short_waiter = asyncio.create_task(solver.solve(_request(timeout=0.01)))

    try:
        done, _ = await asyncio.wait({short_waiter}, timeout=0.2)
        assert short_waiter in done, "short waiter did not use its own deadline"
        with pytest.raises(SolveTimeout):
            await short_waiter
        assert not long_waiter.done()
        assert not backend.cancelled.is_set()
        assert len(backend.calls) == 1

        backend.release.set()
        result = await asyncio.wait_for(long_waiter, timeout=1.0)
        assert result.outcome == Outcome.CLEARANCE
        assert len(backend.calls) == 1
    finally:
        backend.release.set()
        await asyncio.gather(long_waiter, short_waiter, return_exceptions=True)
        await solver.close()


@pytest.mark.asyncio
async def test_concurrent_solver_close_waits_for_all_cleanup_stages(
    monkeypatch,
) -> None:
    """Every concurrent close waiter must await the same ordered cleanup."""
    solver = AutoSolver(backend=FakeBackend(results=[]))
    singleflight_started = asyncio.Event()
    finish_singleflight = asyncio.Event()
    cleanup_steps: list[str] = []

    async def close_singleflight() -> None:
        cleanup_steps.append("singleflight:start")
        singleflight_started.set()
        await finish_singleflight.wait()
        cleanup_steps.append("singleflight:finish")

    async def close_scheduler() -> None:
        cleanup_steps.append("scheduler:close")

    async def clear_cache() -> None:
        cleanup_steps.append("cache:clear")

    monkeypatch.setattr(solver._singleflight, "close", close_singleflight)
    monkeypatch.setattr(solver._scheduler, "close", close_scheduler)
    monkeypatch.setattr(solver._cache, "clear", clear_cache)

    first_close = asyncio.create_task(solver.close())
    await asyncio.wait_for(singleflight_started.wait(), timeout=1.0)
    second_close = asyncio.create_task(solver.close())

    try:
        await asyncio.sleep(0)
        assert not first_close.done()
        assert not second_close.done()
    finally:
        finish_singleflight.set()
        close_results = await asyncio.gather(
            first_close, second_close, return_exceptions=True
        )

    assert close_results == [None, None]
    assert cleanup_steps == [
        "singleflight:start",
        "singleflight:finish",
        "scheduler:close",
        "cache:clear",
    ]


@pytest.mark.asyncio
async def test_cancelled_solver_close_waiter_does_not_skip_cleanup_stages(
    monkeypatch,
) -> None:
    """A later close must finish scheduler and cache cleanup after cancellation."""
    solver = AutoSolver(backend=FakeBackend(results=[]))
    singleflight_started = asyncio.Event()
    finish_singleflight = asyncio.Event()
    cleanup_steps: list[str] = []

    async def close_singleflight() -> None:
        cleanup_steps.append("singleflight:start")
        singleflight_started.set()
        await finish_singleflight.wait()
        cleanup_steps.append("singleflight:finish")

    async def close_scheduler() -> None:
        cleanup_steps.append("scheduler:close")

    async def clear_cache() -> None:
        cleanup_steps.append("cache:clear")

    monkeypatch.setattr(solver._singleflight, "close", close_singleflight)
    monkeypatch.setattr(solver._scheduler, "close", close_scheduler)
    monkeypatch.setattr(solver._cache, "clear", clear_cache)

    first_close = asyncio.create_task(solver.close())
    await asyncio.wait_for(singleflight_started.wait(), timeout=1.0)
    first_close.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first_close

    later_close = asyncio.create_task(solver.close())
    try:
        await asyncio.sleep(0)
        assert not later_close.done()
    finally:
        finish_singleflight.set()
        close_results = await asyncio.gather(later_close, return_exceptions=True)

    assert close_results == [None]
    assert cleanup_steps == [
        "singleflight:start",
        "singleflight:finish",
        "scheduler:close",
        "cache:clear",
    ]
