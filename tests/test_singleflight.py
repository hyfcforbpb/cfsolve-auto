"""Deterministic tests for supervisor-owned shared solve work."""

from __future__ import annotations

import asyncio

import pytest

from cfsolve_auto.errors import SolveTimeout
from cfsolve_auto.models import Outcome, SolvePolicy, SolveRequest, SolveResult
from cfsolve_auto.singleflight import Singleflight


def make_request(**overrides) -> SolveRequest:
    values = dict(
        operation="turnstile",
        url="https://example.com/protected",
        sitekey="widget-a",
        action="login",
        cdata="cdata-a",
        page_source="page-a",
        html="html-a",
        referrer_policy="strict-origin",
        profile_content_hash="profile-a",
        user_agent="UA-a",
    )
    values.update(overrides)
    return SolveRequest(**values)


def make_result() -> SolveResult:
    return SolveResult(outcome=Outcome.TOKEN, token="test-token")


async def test_identical_calls_share_one_factory_and_result():
    flight = Singleflight()
    started = asyncio.Event()
    release = asyncio.Event()
    calls = 0

    async def factory():
        nonlocal calls
        calls += 1
        started.set()
        await release.wait()
        return make_result()

    waiters = [asyncio.create_task(flight.run(make_request(), factory)) for _ in range(8)]
    await asyncio.wait_for(started.wait(), timeout=1.0)
    await asyncio.sleep(0)
    assert calls == 1
    release.set()
    results = await asyncio.gather(*waiters)

    assert results == [make_result()] * 8
    assert all(result is results[0] for result in results)
    await flight.close()


@pytest.mark.parametrize(
    "overrides",
    [
        {"url": "https://example.com/other"},
        {"sitekey": "widget-b"},
        {"action": "other-action"},
    ],
)
async def test_different_paths_and_widgets_never_merge(overrides):
    flight = Singleflight()
    release = asyncio.Event()
    calls = 0

    async def factory():
        nonlocal calls
        calls += 1
        await release.wait()
        return make_result()

    first = asyncio.create_task(flight.run(make_request(), factory))
    second = asyncio.create_task(flight.run(make_request(**overrides), factory))
    await asyncio.sleep(0)
    await asyncio.sleep(0)
    assert calls == 2
    release.set()
    await asyncio.gather(first, second)
    await flight.close()


async def test_cancelled_waiter_does_not_cancel_shared_factory():
    flight = Singleflight()
    started = asyncio.Event()
    release = asyncio.Event()
    finished = asyncio.Event()

    async def factory():
        started.set()
        try:
            await release.wait()
            return make_result()
        finally:
            finished.set()

    cancelled = asyncio.create_task(flight.run(make_request(), factory))
    survivor = asyncio.create_task(flight.run(make_request(), factory))
    await asyncio.wait_for(started.wait(), timeout=1.0)
    cancelled.cancel()
    with pytest.raises(asyncio.CancelledError):
        await cancelled
    await asyncio.sleep(0)
    assert not finished.is_set()

    release.set()
    assert await asyncio.wait_for(survivor, timeout=1.0) == make_result()
    assert finished.is_set()
    await flight.close()


async def test_short_waiter_uses_own_deadline_without_cancelling_shared_factory():
    """A short policy must time out only its waiter, not the shared factory."""
    flight = Singleflight()
    started = asyncio.Event()
    release = asyncio.Event()
    finished = asyncio.Event()
    calls = 0

    async def factory():
        nonlocal calls
        calls += 1
        started.set()
        try:
            await release.wait()
            return make_result()
        finally:
            finished.set()

    long_request = make_request(policy=SolvePolicy(timeout=5.0))
    short_request = make_request(policy=SolvePolicy(timeout=0.01))
    long_waiter = asyncio.create_task(flight.run(long_request, factory))
    await asyncio.wait_for(started.wait(), timeout=1.0)
    short_waiter = asyncio.create_task(flight.run(short_request, factory))

    try:
        done, _ = await asyncio.wait({short_waiter}, timeout=0.2)
        assert short_waiter in done, "short waiter did not use its own deadline"
        with pytest.raises(SolveTimeout):
            await short_waiter
        assert not long_waiter.done()
        assert not finished.is_set()
        assert calls == 1

        release.set()
        assert await asyncio.wait_for(long_waiter, timeout=1.0) == make_result()
        assert finished.is_set()
    finally:
        release.set()
        await asyncio.gather(long_waiter, short_waiter, return_exceptions=True)
        await flight.close()


async def test_all_waiters_receive_the_same_factory_failure():
    flight = Singleflight()
    started = asyncio.Event()
    release = asyncio.Event()
    calls = 0

    async def factory():
        nonlocal calls
        calls += 1
        started.set()
        await release.wait()
        raise RuntimeError("synthetic failure")

    waiters = [asyncio.create_task(flight.run(make_request(), factory)) for _ in range(3)]
    await asyncio.wait_for(started.wait(), timeout=1.0)
    release.set()
    results = await asyncio.gather(*waiters, return_exceptions=True)

    assert calls == 1
    assert all(isinstance(result, RuntimeError) for result in results)
    await flight.close()


async def test_factory_failure_is_shared_then_removed_for_retry():
    flight = Singleflight()
    calls = 0

    async def factory():
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("synthetic failure")
        return make_result()

    with pytest.raises(RuntimeError, match="synthetic failure"):
        await flight.run(make_request(), factory)
    assert await flight.run(make_request(), factory) == make_result()
    assert calls == 2
    await flight.close()


async def test_lone_cancelled_waiter_leaves_factory_supervised_until_close():
    flight = Singleflight()
    started = asyncio.Event()
    finished = asyncio.Event()

    async def factory():
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            finished.set()

    waiter = asyncio.create_task(flight.run(make_request(), factory))
    await asyncio.wait_for(started.wait(), timeout=1.0)
    waiter.cancel()
    with pytest.raises(asyncio.CancelledError):
        await waiter
    await asyncio.sleep(0)
    assert not finished.is_set()

    await flight.close()
    assert finished.is_set()


async def test_close_cancels_inflight_factory_and_cleans_state():
    flight = Singleflight()
    started = asyncio.Event()
    cancelled = asyncio.Event()

    async def factory():
        started.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            cancelled.set()
            raise

    waiter = asyncio.create_task(flight.run(make_request(), factory))
    await asyncio.wait_for(started.wait(), timeout=1.0)
    await flight.close()

    assert cancelled.is_set()
    with pytest.raises(asyncio.CancelledError):
        await waiter
    with pytest.raises(RuntimeError, match="closed"):
        await flight.run(make_request(), factory)
    await flight.close()


async def test_concurrent_close_calls_wait_for_the_same_cleanup():
    """A concurrent close must not return before the shared cleanup finishes."""
    flight = Singleflight()
    factory_started = asyncio.Event()
    cleanup_started = asyncio.Event()
    finish_cleanup = asyncio.Event()
    cleanup_finished = asyncio.Event()

    async def factory():
        factory_started.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            cleanup_started.set()
            await finish_cleanup.wait()
            cleanup_finished.set()
            raise

    waiter = asyncio.create_task(flight.run(make_request(), factory))
    await asyncio.wait_for(factory_started.wait(), timeout=1.0)
    first_close = asyncio.create_task(flight.close())
    await asyncio.wait_for(cleanup_started.wait(), timeout=1.0)
    second_close = asyncio.create_task(flight.close())

    try:
        await asyncio.sleep(0)
        assert not first_close.done()
        assert not second_close.done()
    finally:
        finish_cleanup.set()
        close_results = await asyncio.gather(
            first_close, second_close, return_exceptions=True
        )
        await asyncio.gather(waiter, return_exceptions=True)

    assert close_results == [None, None]
    assert cleanup_finished.is_set()


async def test_cancelling_first_close_waiter_does_not_cancel_cleanup():
    """Cancelling a close waiter must leave factory cleanup running."""
    flight = Singleflight()
    factory_started = asyncio.Event()
    cleanup_started = asyncio.Event()
    finish_cleanup = asyncio.Event()
    cleanup_finished = asyncio.Event()
    factory_finished = asyncio.Event()

    async def factory():
        factory_started.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            cleanup_started.set()
            await finish_cleanup.wait()
            cleanup_finished.set()
            raise
        finally:
            factory_finished.set()

    waiter = asyncio.create_task(flight.run(make_request(), factory))
    await asyncio.wait_for(factory_started.wait(), timeout=1.0)
    first_close = asyncio.create_task(flight.close())
    await asyncio.wait_for(cleanup_started.wait(), timeout=1.0)

    first_close.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first_close

    try:
        assert not factory_finished.is_set()
    finally:
        finish_cleanup.set()
        await asyncio.gather(waiter, return_exceptions=True)

    await asyncio.wait_for(cleanup_finished.wait(), timeout=1.0)


async def test_close_after_cancelled_waiter_waits_for_remaining_cleanup():
    """A later close must await cleanup orphaned by a cancelled first waiter."""
    flight = Singleflight()
    factory_started = asyncio.Event()
    cleanup_started = asyncio.Event()
    finish_cleanup = asyncio.Event()
    cleanup_finished = asyncio.Event()

    async def factory():
        factory_started.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            cleanup_started.set()
            await finish_cleanup.wait()
            cleanup_finished.set()
            raise

    waiter = asyncio.create_task(flight.run(make_request(), factory))
    await asyncio.wait_for(factory_started.wait(), timeout=1.0)
    first_close = asyncio.create_task(flight.close())
    await asyncio.wait_for(cleanup_started.wait(), timeout=1.0)
    first_close.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first_close

    later_close = asyncio.create_task(flight.close())
    try:
        await asyncio.sleep(0)
        assert not later_close.done()
    finally:
        finish_cleanup.set()
        close_results = await asyncio.gather(later_close, return_exceptions=True)
        await asyncio.gather(waiter, return_exceptions=True)

    assert close_results == [None]
    assert cleanup_finished.is_set()
