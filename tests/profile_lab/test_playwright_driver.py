"""Offline contracts for the maintenance-only async Playwright driver."""

from __future__ import annotations

import asyncio
import json
import sys
from types import SimpleNamespace
from typing import Any

import pytest

from tools.profile_lab.driver import (
    BrowserDriver,
    DriverCapabilityError,
)
from tools.profile_lab.models import AcceptanceOracle
from tools.profile_lab.playwright_driver import create_driver

URL = "https://example.test/challenge"
PROXY = "http://proxy-user:proxy-password@proxy.test:8080"
COOKIE = "cf_clearance"
COOKIE_VALUE = "cookie-secret-value"
TOKEN_VALUE = "token-secret-value"
RAW_HTML = "<html>private challenge body token-secret-value</html>"


class FakeRequest:
    def __init__(self, response: "FakeResponse | Exception") -> None:
        self.response = response
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.disposed = 0

    async def get(self, url: str, **kwargs: Any) -> "FakeResponse":
        self.calls.append((url, kwargs))
        if isinstance(self.response, Exception):
            raise self.response
        return self.response

    async def dispose(self) -> None:
        self.disposed += 1


class FakeResponse:
    def __init__(self, status: int, body: str = "", *, url: str | None = URL) -> None:
        self.status = status
        self.body = body
        self.url = url

    async def text(self) -> str:
        return self.body


class FakePage:
    def __init__(
        self,
        *,
        html: str = RAW_HTML,
        response: FakeResponse | None = None,
        error: Exception | None = None,
    ) -> None:
        self.html = html
        self.response = response or FakeResponse(403)
        self.error = error
        self.goto_calls: list[tuple[str, dict[str, Any]]] = []
        self.content_calls = 0
        self.closed = 0

    async def goto(self, url: str, **kwargs: Any) -> FakeResponse:
        self.goto_calls.append((url, kwargs))
        if self.error:
            raise self.error
        return self.response

    async def content(self) -> str:
        self.content_calls += 1
        if self.error:
            raise self.error
        return self.html

    async def close(self) -> None:
        self.closed += 1
        if self.error:
            raise self.error


class BlockingClosePage(FakePage):
    def __init__(self) -> None:
        super().__init__()
        self.close_started = asyncio.Event()
        self.finish_close = asyncio.Event()
        self.close_completed = 0

    async def close(self) -> None:
        self.closed += 1
        self.close_started.set()
        await self.finish_close.wait()
        self.close_completed += 1


class FakeContext:
    def __init__(
        self,
        *,
        page: FakePage | None = None,
        cookies: list[dict[str, Any]] | None = None,
        request: FakeRequest | None = None,
        close_error: Exception | None = None,
    ) -> None:
        self.page = page or FakePage()
        self.cookie_records = [
            {"domain": "example.test", "path": "/", **record}
            for record in (cookies or [])
        ]
        self.request = request or FakeRequest(FakeResponse(403))
        self.close_error = close_error
        self.new_page_calls = 0
        self.cookies_calls: list[str | None] = []
        self.closed = 0
        self.new_page_error: Exception | None = None

    async def new_page(self) -> FakePage:
        self.new_page_calls += 1
        if self.new_page_error:
            raise self.new_page_error
        return self.page

    async def cookies(self, url: str | None = None) -> list[dict[str, Any]]:
        self.cookies_calls.append(url)
        return self.cookie_records

    async def close(self) -> None:
        self.closed += 1
        if self.close_error:
            raise self.close_error


class FakeBrowser:
    def __init__(
        self,
        contexts: list[FakeContext] | None = None,
        *,
        new_context_error: Exception | None = None,
        close_error: Exception | None = None,
    ) -> None:
        self.contexts = contexts or [FakeContext()]
        self.new_context_error = new_context_error
        self.close_error = close_error
        self.new_context_calls: list[dict[str, Any]] = []
        self.closed = 0

    async def new_context(self, **kwargs: Any) -> FakeContext:
        self.new_context_calls.append(kwargs)
        if self.new_context_error:
            raise self.new_context_error
        return self.contexts[len(self.new_context_calls) - 1]

    async def close(self) -> None:
        self.closed += 1
        if self.close_error:
            raise self.close_error


class FakeChromium:
    def __init__(
        self,
        browser: FakeBrowser,
        *,
        launch_error: Exception | None = None,
    ) -> None:
        self.browser = browser
        self.launch_error = launch_error
        self.launch_calls: list[dict[str, Any]] = []

    async def launch(self, **kwargs: Any) -> FakeBrowser:
        self.launch_calls.append(kwargs)
        if self.launch_error:
            raise self.launch_error
        return self.browser


class FakePlaywright:
    def __init__(self, browser: FakeBrowser, **kwargs: Any) -> None:
        self.chromium = FakeChromium(browser, **kwargs)
        self.stopped = 0
        self.stop_error: Exception | None = None

    async def stop(self) -> None:
        self.stopped += 1
        if self.stop_error:
            raise self.stop_error


class FakeManager:
    def __init__(self, playwright: FakePlaywright) -> None:
        self.playwright = playwright
        self.started = 0

    async def start(self) -> FakePlaywright:
        self.started += 1
        return self.playwright


class FakeFactory:
    def __init__(self, manager: FakeManager) -> None:
        self.manager = manager
        self.calls = 0

    def __call__(self) -> FakeManager:
        self.calls += 1
        return self.manager


def make_driver(
    *,
    html: str = '<div id="challenge-form">Checking</div>',
    cookies: list[dict[str, Any]] | None = None,
    replay: FakeResponse | Exception | None = None,
    negative: FakeResponse | Exception | None = None,
    negative_cookies: list[dict[str, Any]] | None = None,
    observe_delay_ms: int = 0,
    **options: Any,
) -> tuple[BrowserDriver, FakePlaywright, FakeBrowser, FakeContext, FakeContext]:
    current = FakeContext(
        page=FakePage(html=html, response=FakeResponse(403)),
        cookies=cookies or [],
        request=FakeRequest(replay or FakeResponse(403)),
    )
    fresh = FakeContext(
        page=FakePage(),
        cookies=negative_cookies or [],
        request=FakeRequest(negative or FakeResponse(403)),
    )
    browser = FakeBrowser([current, fresh])
    playwright = FakePlaywright(browser)
    manager = FakeManager(playwright)
    driver = create_driver(
        observe_delay_ms=observe_delay_ms,
        playwright_factory=FakeFactory(manager),
        **options,
    )
    return driver, playwright, browser, current, fresh


async def started_driver(**kwargs: Any):
    driver, playwright, browser, current, fresh = make_driver(**kwargs)
    await driver.start()
    await driver.navigate(URL)
    return driver, playwright, browser, current, fresh


async def test_start_launches_configured_browser_and_creates_page() -> None:
    driver, playwright, browser, current, _ = make_driver(
        executable_path="C:/browser/msedge.exe",
        headless=False,
        proxy_url=PROXY,
    )

    await driver.start()

    assert playwright.chromium.launch_calls == [
        {
            "headless": False,
            "executable_path": "C:/browser/msedge.exe",
            "proxy": {"server": PROXY},
        }
    ]
    assert browser.new_context_calls == [{}]
    assert current.new_page_calls == 1
    assert isinstance(driver, BrowserDriver)


@pytest.mark.parametrize(
    ("html", "challenge_type"),
    [
        ('<div class="cf-turnstile"></div>', "turnstile"),
        ('<div id="challenge-form"></div>', "challenge"),
        ("<script>window._cf_chl_opt = {}</script>", "challenge"),
        ("<script src='/cdn-cgi/challenge-platform/h/b/orchestrate.js'></script>", "challenge"),
        ("<html><body>__jsl_clearance_s=...</body></html>", "jsl"),
        ("<html><body>__jsluid_s=...</body></html>", "jsl"),
    ],
)
async def test_observe_detects_explicit_cloudflare_markers(
    html: str, challenge_type: str
) -> None:
    driver, _, _, _, _ = await started_driver(html=html)

    observation = await driver.observe()

    assert observation.challenge_observed is True
    assert observation.challenge_type == challenge_type


@pytest.mark.parametrize(
    "html",
    [
        "<html><body>Welcome to the challenge of testing turnstile layouts</body></html>",
        "<html><body>JavaScript is required</body></html>",
        "<html><body>Just a moment...</body></html>",
    ],
)
async def test_observe_does_not_infer_challenge_from_generic_text(html: str) -> None:
    driver, _, _, _, _ = await started_driver(html=html)

    observation = await driver.observe()

    assert observation.challenge_observed is False
    assert observation.challenge_type is None


async def test_observe_records_status_secrets_and_only_sanitized_summary() -> None:
    driver, _, _, _, _ = await started_driver(
        html='<div class="cf-turnstile"></div>' + RAW_HTML,
        cookies=[{"name": COOKIE, "value": COOKIE_VALUE}],
        proxy_url=PROXY,
    )

    observation = await driver.observe()

    assert observation.http_status == 403
    assert observation.html.endswith(RAW_HTML)
    assert observation.cookies == {COOKIE: COOKIE_VALUE}
    assert observation.proxy_url == PROXY
    assert set(observation.artifacts) == {"capture-summary.json"}
    summary = json.loads(observation.artifacts["capture-summary.json"])
    assert summary == {
        "http_status": 403,
        "challenge_observed": True,
        "challenge_type": "turnstile",
        "cookie_count": 1,
        "token_count": 0,
    }
    serialized = repr(observation) + repr(driver) + str(summary)
    for secret in (RAW_HTML, COOKIE, COOKIE_VALUE, TOKEN_VALUE, PROXY, "proxy-user", "proxy-password"):
        assert secret not in serialized


async def test_observe_delay_is_bounded_and_uses_configured_timeout() -> None:
    driver, _, _, current, _ = make_driver(
        navigation_timeout_ms=1234, observe_delay_ms=17
    )
    delays: list[int] = []

    async def record_delay(milliseconds: int) -> None:
        delays.append(milliseconds)

    driver._sleep = record_delay  # type: ignore[attr-defined]

    await driver.start()
    await driver.navigate(URL)
    await driver.observe()

    assert current.page.goto_calls == [(URL, {"timeout": 1234, "wait_until": "domcontentloaded"})]
    assert delays == [17]


async def test_cookie_acceptance_requires_named_cookie_replay_and_no_markers() -> None:
    driver, _, _, current, _ = await started_driver(
        cookies=[{"name": COOKIE, "value": COOKIE_VALUE}],
        replay=FakeResponse(204, "<html>accepted</html>"),
    )

    assert await driver.run_acceptance_oracle(AcceptanceOracle("cookie", COOKIE)) is True
    assert current.cookies_calls == [URL]
    assert current.request.calls == [(URL, {"timeout": 30000, "max_redirects": 10})]
    # The shared BrowserContext.request is owned by the context, not the oracle;
    # disposing it here would break subsequent retries on the same context.
    assert current.request.disposed == 0


@pytest.mark.parametrize(
    ("domain", "path"),
    [("unrelated.test", "/"), ("example.test", "/unrelated")],
)
async def test_cookie_acceptance_rejects_same_name_with_wrong_domain_or_path(
    domain: str, path: str
) -> None:
    driver, _, _, current, _ = await started_driver(
        cookies=[
            {
                "name": COOKIE,
                "value": COOKIE_VALUE,
                "domain": domain,
                "path": path,
            }
        ],
        replay=FakeResponse(200, "<html>accepted</html>"),
    )

    assert await driver.run_acceptance_oracle(AcceptanceOracle("cookie", COOKIE)) is False
    assert current.cookies_calls == [URL]
    assert current.request.calls == []


async def test_acceptance_response_metadata_is_separate_from_initial_navigation() -> None:
    final_url = "https://example.test/final?from=acceptance"
    driver, _, _, _, _ = await started_driver(
        cookies=[{"name": COOKIE, "value": COOKIE_VALUE}],
        replay=FakeResponse(200, "<html>accepted</html>", url=final_url),
    )
    initial = await driver.observe()

    assert initial.http_status == 403
    assert initial.accepted_http_status is None
    assert initial.accepted_body_nonempty is False
    assert initial.accepted_url is None

    assert await driver.run_acceptance_oracle(AcceptanceOracle("cookie", COOKIE)) is True
    accepted = await driver.observe()

    assert accepted.http_status == 403
    assert accepted.accepted_http_status == 200
    assert accepted.accepted_body_nonempty is True
    assert accepted.accepted_url == final_url
    assert final_url not in repr(accepted)


async def test_shared_request_survives_positive_acceptance_for_second_replay() -> None:
    driver, _, _, current, _ = await started_driver(
        cookies=[{"name": COOKIE, "value": COOKIE_VALUE}],
        replay=FakeResponse(204, "<html>accepted</html>"),
    )

    first = await driver.run_acceptance_oracle(AcceptanceOracle("cookie", COOKIE))
    second = await driver.run_acceptance_oracle(AcceptanceOracle("cookie", COOKIE))

    assert first is True
    assert second is True
    assert current.request.calls == [
        (URL, {"timeout": 30000, "max_redirects": 10}),
        (URL, {"timeout": 30000, "max_redirects": 10}),
    ]
    assert current.request.disposed == 0


@pytest.mark.parametrize(
    ("cookies", "replay"),
    [
        ([], FakeResponse(200, "<html>accepted</html>")),
        ([{"name": "other", "value": COOKIE_VALUE}], FakeResponse(200, "accepted")),
        ([{"name": COOKIE, "value": COOKIE_VALUE}], FakeResponse(403, "accepted")),
        ([{"name": COOKIE, "value": COOKIE_VALUE}], FakeResponse(500, "accepted")),
        ([{"name": COOKIE, "value": COOKIE_VALUE}], FakeResponse(200, '<div class="cf-turnstile">')),
        ([{"name": COOKIE, "value": COOKIE_VALUE}], FakeResponse(302, '<div id="challenge-stage">')),
        ([{"name": COOKIE, "value": COOKIE_VALUE}], FakeResponse(302, "<html>accepted</html>")),
        ([{"name": COOKIE, "value": COOKIE_VALUE}], FakeResponse(200, "")),
        ([{"name": COOKIE, "value": COOKIE_VALUE}], FakeResponse(200, " \n\t")),
        (
            [{"name": COOKIE, "value": COOKIE_VALUE}],
            FakeResponse(200, "<html>accepted</html>", url="https://other.test/challenge"),
        ),
        (
            [{"name": COOKIE, "value": COOKIE_VALUE}],
            FakeResponse(200, "<html>accepted</html>", url="http://example.test/challenge"),
        ),
        (
            [{"name": COOKIE, "value": COOKIE_VALUE}],
            FakeResponse(200, "<html>accepted</html>", url="https://example.test:444/challenge"),
        ),
        (
            [{"name": COOKIE, "value": COOKIE_VALUE}],
            FakeResponse(200, "<html>accepted</html>", url=None),
        ),
    ],
)
async def test_cookie_acceptance_rejects_missing_cookie_bad_status_or_challenge(
    cookies: list[dict[str, Any]], replay: FakeResponse
) -> None:
    driver, _, _, _, _ = await started_driver(cookies=cookies, replay=replay)

    assert await driver.run_acceptance_oracle(AcceptanceOracle("cookie", COOKIE)) is False


async def test_negative_control_uses_fresh_context_and_disposes_request() -> None:
    driver, _, browser, current, fresh = await started_driver(
        cookies=[{"name": COOKIE, "value": COOKIE_VALUE}],
        negative=FakeResponse(403, '<div id="challenge-form">'),
    )

    assert await driver.run_negative_control() is False
    assert len(browser.new_context_calls) == 2
    assert fresh.request.calls == [(URL, {"timeout": 30000, "max_redirects": 10})]
    assert fresh.request.disposed == 1
    assert fresh.closed == 1
    await driver.close()
    assert current.closed == 1


async def test_negative_control_closes_fresh_context_when_cleanup_fails() -> None:
    driver, _, _, _, fresh = await started_driver(
        negative=FakeResponse(403, '<div id="challenge-form">')
    )
    fresh.close_error = RuntimeError(RAW_HTML + COOKIE_VALUE + PROXY)

    assert await driver.run_negative_control() is False
    assert fresh.closed == 1


async def test_unexpected_fresh_context_success_invalidates_capture() -> None:
    driver, _, _, _, fresh = await started_driver(
        negative=FakeResponse(200, "<html>ordinary page</html>")
    )

    assert await driver.run_negative_control() is True
    assert fresh.closed == 1


@pytest.mark.parametrize(
    "negative",
    [
        FakeResponse(302, "<html>ordinary page</html>"),
        FakeResponse(200, ""),
        FakeResponse(200, "<html>ordinary page</html>", url="https://other.test/challenge"),
    ],
)
async def test_negative_control_uses_the_same_strict_final_response_acceptance(
    negative: FakeResponse,
) -> None:
    driver, _, _, _, fresh = await started_driver(negative=negative)

    assert await driver.run_negative_control() is False
    assert fresh.closed == 1


async def test_fresh_context_clearance_alone_is_not_unexpected_success() -> None:
    driver, _, _, _, _ = await started_driver(
        negative=FakeResponse(403, "<html>denied</html>"),
        negative_cookies=[{"name": COOKIE, "value": COOKIE_VALUE}],
    )

    assert await driver.run_negative_control() is False


async def test_token_acceptance_is_an_explicit_capability_error() -> None:
    driver, _, _, _, _ = await started_driver()

    with pytest.raises(DriverCapabilityError) as caught:
        await driver.run_acceptance_oracle(AcceptanceOracle("token", TOKEN_VALUE))

    assert "token acceptance" in str(caught.value).lower()
    assert TOKEN_VALUE not in str(caught.value)
    assert TOKEN_VALUE not in repr(caught.value)


async def test_partial_start_failure_closes_page_context_browser_and_playwright() -> None:
    current = FakeContext()
    browser = FakeBrowser([current])
    playwright = FakePlaywright(browser)
    driver = create_driver(playwright_factory=FakeFactory(FakeManager(playwright)))
    current.new_page_error = RuntimeError(RAW_HTML + COOKIE_VALUE + PROXY)

    with pytest.raises(RuntimeError) as caught:
        await driver.start()

    assert current.page.closed == 0
    assert current.closed == 1
    assert browser.closed == 1
    assert playwright.stopped == 1
    await driver.close()
    assert current.closed == 1
    assert browser.closed == 1
    assert playwright.stopped == 1
    for secret in (RAW_HTML, COOKIE_VALUE, PROXY):
        assert secret not in str(caught.value)
        assert secret not in repr(caught.value)


@pytest.mark.parametrize("failure_stage", ["launch", "context"])
async def test_earlier_partial_start_failures_close_created_resources(
    failure_stage: str,
) -> None:
    current = FakeContext()
    browser = FakeBrowser(
        [current],
        new_context_error=RuntimeError(RAW_HTML) if failure_stage == "context" else None,
    )
    playwright = FakePlaywright(
        browser, launch_error=RuntimeError(RAW_HTML) if failure_stage == "launch" else None
    )
    driver = create_driver(playwright_factory=FakeFactory(FakeManager(playwright)))

    with pytest.raises(RuntimeError) as caught:
        await driver.start()

    assert current.closed == 0
    assert browser.closed == (1 if failure_stage == "context" else 0)
    assert playwright.stopped == 1
    assert RAW_HTML not in str(caught.value)
    assert RAW_HTML not in repr(caught.value)


@pytest.mark.parametrize("cancellation", ["cancel", "timeout"])
async def test_close_waiter_cancellation_does_not_abandon_resource_cleanup(
    cancellation: str,
) -> None:
    page = BlockingClosePage()
    current = FakeContext(page=page)
    browser = FakeBrowser([current])
    playwright = FakePlaywright(browser)
    driver = create_driver(playwright_factory=FakeFactory(FakeManager(playwright)))
    await driver.start()
    waiter = asyncio.create_task(driver.close())
    await asyncio.wait_for(page.close_started.wait(), timeout=0.1)

    if cancellation == "cancel":
        waiter.cancel()
        with pytest.raises(asyncio.CancelledError):
            await waiter
    else:
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(waiter, timeout=0)

    page.finish_close.set()
    await asyncio.wait_for(driver.close(), timeout=0.1)

    assert (
        page.closed,
        page.close_completed,
        current.closed,
        browser.closed,
        playwright.stopped,
    ) == (1, 1, 1, 1, 1)


async def test_close_attempts_every_resource_and_is_idempotent_after_failures() -> None:
    raw = RuntimeError(RAW_HTML + COOKIE_VALUE + TOKEN_VALUE + PROXY)
    current = FakeContext(close_error=raw)
    browser = FakeBrowser([current], close_error=raw)
    playwright = FakePlaywright(browser)
    driver = create_driver(
        proxy_url=PROXY, playwright_factory=FakeFactory(FakeManager(playwright))
    )
    await driver.start()

    with pytest.raises(RuntimeError) as first:
        await driver.close()
    await driver.close()

    assert current.page.closed == 1
    assert current.closed == 1
    assert browser.closed == 1
    assert playwright.stopped == 1
    for secret in (RAW_HTML, COOKIE_VALUE, TOKEN_VALUE, PROXY):
        assert secret not in str(first.value)
        assert secret not in repr(first.value)


async def test_close_still_stops_playwright_when_page_context_and_browser_fail() -> None:
    raw = RuntimeError(RAW_HTML + COOKIE_VALUE + PROXY)
    current = FakeContext(close_error=raw)
    current.page.error = raw
    browser = FakeBrowser([current], close_error=raw)
    playwright = FakePlaywright(browser)
    playwright.stop_error = raw
    driver = create_driver(playwright_factory=FakeFactory(FakeManager(playwright)))
    await driver.start()

    with pytest.raises(RuntimeError) as caught:
        await driver.close()
    await driver.close()

    assert (current.page.closed, current.closed, browser.closed, playwright.stopped) == (
        1,
        1,
        1,
        1,
    )
    for secret in (RAW_HTML, COOKIE_VALUE, PROXY):
        assert secret not in str(caught.value)
        assert secret not in repr(caught.value)


@pytest.mark.parametrize("operation", ["navigate", "observe", "acceptance", "negative"])
async def test_browser_errors_are_sanitized_and_cleanup_still_completes(
    operation: str,
) -> None:
    raw = RuntimeError(RAW_HTML + COOKIE_VALUE + TOKEN_VALUE + PROXY)
    driver, playwright, browser, current, fresh = make_driver(
        replay=raw,
        negative=raw,
        proxy_url=PROXY,
        cookies=[{"name": COOKIE, "value": COOKIE_VALUE}],
    )
    await driver.start()
    if operation == "observe":
        await driver.navigate(URL)
        current.page.error = raw
    elif operation != "navigate":
        await driver.navigate(URL)

    with pytest.raises(RuntimeError) as caught:
        if operation == "navigate":
            current.page.error = raw
            await driver.navigate(URL)
        elif operation == "observe":
            await driver.observe()
        elif operation == "acceptance":
            await driver.run_acceptance_oracle(AcceptanceOracle("cookie", COOKIE))
        else:
            await driver.run_negative_control()
    current.page.error = None
    await driver.close()

    assert current.closed == 1 and browser.closed == 1 and playwright.stopped == 1
    if operation == "negative":
        assert fresh.closed == 1
    for secret in (RAW_HTML, COOKIE_VALUE, TOKEN_VALUE, PROXY):
        assert secret not in str(caught.value)
        assert secret not in repr(caught.value)


def test_playwright_import_is_lazy_until_start() -> None:
    driver, playwright, _, _, _ = make_driver()

    assert driver is not None
    assert playwright.stopped == 0


def test_missing_playwright_is_a_typed_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(sys.modules, "playwright", None)
    monkeypatch.delitem(sys.modules, "playwright.async_api", raising=False)

    with pytest.raises(DriverCapabilityError, match="optional Playwright"):
        create_driver()


async def test_real_factory_loads_async_playwright_lazily(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []
    module = SimpleNamespace(async_playwright=lambda: calls.append("factory"))
    monkeypatch.setitem(sys.modules, "playwright", SimpleNamespace())
    monkeypatch.setitem(sys.modules, "playwright.async_api", module)
    driver = create_driver()

    assert calls == []
    with pytest.raises(RuntimeError, match="startup"):
        await driver.start()
    assert calls == ["factory"]
