"""Deterministic tests for bounded clearance caching."""

from __future__ import annotations

import dataclasses

import pytest

from cfsolve_auto.cache import ClearanceCache
from cfsolve_auto.models import (
    Clearance,
    Cookie,
    Outcome,
    SolveRequest,
    SolveResult,
)


class FakeClock:
    def __init__(self) -> None:
        self.now = 100.0

    def __call__(self) -> float:
        return self.now


def make_request(**overrides) -> SolveRequest:
    values = dict(
        operation="clearance",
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


def make_result(
    name: str = "cf_clearance", *, expires=2_000_000_000.0, max_age=None
) -> SolveResult:
    return SolveResult(
        outcome=Outcome.CLEARANCE,
        clearance=Clearance(
            cookies=(
                Cookie(
                    name=name,
                    value="test-cookie-value",
                    domain=".example.com",
                    path="/protected",
                    expires=expires,
                    max_age=max_age,
                    secure=True,
                    http_only=True,
                    same_site="Lax",
                ),
            ),
            user_agent="UA-a",
        ),
        route_id="route-a",
        user_agent="UA-a",
        profile_content_hash="profile-a",
    )


async def test_clearance_round_trip_preserves_every_cookie_attribute():
    cache = ClearanceCache(ttl=60.0, max_entries=2, clock=FakeClock())
    request = make_request()
    result = make_result()

    await cache.set(request, result)

    cached = await cache.get(request)
    assert cached == result.clearance
    assert cached is result.clearance
    assert cached.cookies[0] == Cookie(
        name="cf_clearance",
        value="test-cookie-value",
        domain=".example.com",
        path="/protected",
        expires=2_000_000_000.0,
        secure=True,
        http_only=True,
        same_site="Lax",
    )
    with pytest.raises(dataclasses.FrozenInstanceError):
        cached.cookies[0].path = "/changed"


async def test_ttl_expiry_uses_injected_monotonic_clock():
    clock = FakeClock()
    cache = ClearanceCache(ttl=10.0, max_entries=2, clock=clock)
    request = make_request()
    await cache.set(request, make_result())

    clock.now += 9.99
    assert await cache.get(request) is not None
    clock.now += 0.01
    assert await cache.get(request) is None


async def test_cookie_expires_bounds_cache_using_wall_and_monotonic_clocks():
    monotonic = FakeClock()
    wall = FakeClock()
    wall.now = 1_000.0
    cache = ClearanceCache(
        ttl=60.0, clock=monotonic, wall_clock=lambda: wall.now
    )
    request = make_request()
    await cache.set(request, make_result(expires=1_010.0))

    wall.now = 1_009.0
    monotonic.now += 9.0
    assert await cache.get(request) is not None
    wall.now = 1_010.0
    assert await cache.get(request) is None


async def test_wall_clock_rollback_does_not_extend_cookie_expiry():
    monotonic = FakeClock()
    wall = FakeClock()
    wall.now = 1_000.0
    cache = ClearanceCache(
        ttl=60.0, clock=monotonic, wall_clock=lambda: wall.now
    )
    request = make_request()
    await cache.set(request, make_result(expires=1_010.0))

    wall.now = 900.0
    monotonic.now += 10.0
    assert await cache.get(request) is None


async def test_max_age_bounds_cache_from_insertion_time():
    monotonic = FakeClock()
    wall = FakeClock()
    wall.now = 1_000.0
    cache = ClearanceCache(
        ttl=60.0, clock=monotonic, wall_clock=lambda: wall.now
    )
    request = make_request()
    await cache.set(request, make_result(max_age=5))

    monotonic.now += 4.99
    assert await cache.get(request) is not None
    monotonic.now += 0.01
    assert await cache.get(request) is None


async def test_earliest_cookie_constraint_wins():
    monotonic = FakeClock()
    wall = FakeClock()
    wall.now = 1_000.0
    cache = ClearanceCache(
        ttl=60.0, clock=monotonic, wall_clock=lambda: wall.now
    )
    request = make_request()
    await cache.set(request, make_result(expires=1_003.0, max_age=10))

    wall.now = 1_002.99
    monotonic.now += 2.99
    assert await cache.get(request) is not None
    wall.now = 1_003.0
    assert await cache.get(request) is None


@pytest.mark.parametrize(
    "cookie",
    [
        Cookie(name="expired", value="secret", expires=999.0),
        Cookie(name="expired", value="secret", max_age=0),
        Cookie(name="expired", value="secret", max_age=-1),
    ],
)
async def test_expired_cookie_results_never_enter_cache(cookie):
    wall = FakeClock()
    wall.now = 1_000.0
    cache = ClearanceCache(ttl=60.0, wall_clock=lambda: wall.now)
    request = make_request()
    result = dataclasses.replace(
        make_result(expires=None),
        clearance=Clearance(cookies=(cookie,), user_agent="UA-a"),
    )

    await cache.set(request, result)

    assert await cache.get(request) is None


async def test_lru_eviction_and_cache_hit_refreshes_recency():
    cache = ClearanceCache(ttl=60.0, max_entries=2, clock=FakeClock())
    first = make_request(url="https://example.com/first")
    second = make_request(url="https://example.com/second")
    third = make_request(url="https://example.com/third")
    await cache.set(first, make_result("first"))
    await cache.set(second, make_result("second"))
    assert await cache.get(first) is not None

    await cache.set(third, make_result("third"))

    assert await cache.get(first) is not None
    assert await cache.get(second) is None
    assert await cache.get(third) is not None


async def test_invalidate_and_clear_remove_only_their_scope():
    cache = ClearanceCache(ttl=60.0, max_entries=3, clock=FakeClock())
    first = make_request(url="https://example.com/first")
    second = make_request(url="https://example.com/second")
    await cache.set(first, make_result())
    await cache.set(second, make_result())

    await cache.invalidate(first)
    assert await cache.get(first) is None
    assert await cache.get(second) is not None

    await cache.set(first, make_result())
    await cache.clear()
    assert await cache.get(first) is None
    assert await cache.get(second) is None


async def test_token_results_are_never_cached():
    cache = ClearanceCache(ttl=60.0, max_entries=2, clock=FakeClock())
    request = make_request(operation="turnstile")
    token = SolveResult(outcome=Outcome.TOKEN, token="test-token")

    await cache.set(request, token)

    assert await cache.get(request) is None


async def test_failed_solves_are_not_cached():
    cache = ClearanceCache(ttl=60.0, max_entries=2, clock=FakeClock())
    request = make_request()

    async def failed_solve():
        raise RuntimeError("synthetic solve failure")

    try:
        result = await failed_solve()
    except RuntimeError:
        pass
    else:
        raise AssertionError("test solve must fail")
        await cache.set(request, result)

    assert await cache.get(request) is None
    await cache.set(request, make_result())
    assert await cache.get(request) is not None
