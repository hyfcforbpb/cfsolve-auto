"""Real, maintenance-only Playwright implementation of ``BrowserDriver``.

Playwright is imported lazily so production and offline maintenance tooling do
not acquire a browser dependency. Raw browser values never enter exceptions or
this driver's representation; they are confined to ``BrowserObservation``.
"""

from __future__ import annotations

import asyncio
import importlib
import json
import re
from collections.abc import Callable, Mapping
from typing import Any
from urllib.parse import urlsplit

from tools.profile_lab.driver import (
    BrowserDriver,
    BrowserObservation,
    DriverCapabilityError,
)
from tools.profile_lab.models import AcceptanceOracle

# Explicit Cloudflare challenge implementations, not generic page wording.
_CHALLENGE_MARKERS: tuple[tuple[str, tuple[re.Pattern[str], ...]], ...] = (
    ("turnstile", (re.compile(r"\bcf-turnstile\b", re.IGNORECASE),)),
    (
        "challenge",
        (
            re.compile(r"\b(?:id|class)=[\"'][^\"']*\bchallenge-(?:form|stage|platform)\b", re.IGNORECASE),
            re.compile(r"\bwindow\._cf_chl_opt\b"),
            re.compile(r"/cdn-cgi/challenge-platform/"),
        ),
    ),
    (
        "jsl",
        (
            re.compile(r"\b__jsl_clearance(?:_[a-z0-9]+)?\b", re.IGNORECASE),
            re.compile(r"\b__jsluid(?:_[a-z0-9]+)?\b", re.IGNORECASE),
        ),
    ),
)


class BrowserDriverError(RuntimeError):
    """A browser operation failed; underlying details are deliberately hidden."""

    def __init__(self, operation: str) -> None:
        super().__init__(f"Browser {operation} failed; browser details are redacted")

    def __repr__(self) -> str:
        return "BrowserDriverError()"


def _challenge_type(html: str) -> str | None:
    for challenge_type, markers in _CHALLENGE_MARKERS:
        if any(marker.search(html) for marker in markers):
            return challenge_type
    return None


def _cookie_matches_url(record: Mapping[str, Any], target_url: str) -> bool:
    try:
        target = urlsplit(target_url)
        hostname = target.hostname
    except ValueError:
        return False
    domain = record.get("domain")
    cookie_path = record.get("path")
    if hostname is None or not isinstance(domain, str) or not isinstance(cookie_path, str):
        return False
    cookie_domain = domain.lower().removeprefix(".")
    hostname = hostname.lower()
    if not cookie_domain or not (
        hostname == cookie_domain or hostname.endswith(f".{cookie_domain}")
    ):
        return False
    if not cookie_path.startswith("/"):
        return False
    request_path = target.path or "/"
    return request_path == cookie_path or request_path.startswith(
        cookie_path if cookie_path.endswith("/") else f"{cookie_path}/"
    )


def _cookie_values(records: object, target_url: str | None = None) -> dict[str, str]:
    if not isinstance(records, (list, tuple)):
        return {}
    result: dict[str, str] = {}
    for record in records:
        if not isinstance(record, Mapping):
            continue
        if target_url is not None and not _cookie_matches_url(record, target_url):
            continue
        name = record.get("name")
        value = record.get("value")
        if isinstance(name, str) and isinstance(value, str):
            result[name] = value
    return result


def _summary(observation: BrowserObservation) -> bytes:
    """Serialize an allowlist, never raw HTML, cookie values, or proxy data."""
    return json.dumps(
        {
            "http_status": observation.http_status,
            "challenge_observed": observation.challenge_observed,
            "challenge_type": observation.challenge_type,
            "cookie_count": len(observation.cookies),
            "token_count": len(observation.tokens),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _same_origin(target_url: str, final_url: str) -> bool:
    try:
        target = urlsplit(target_url)
        final = urlsplit(final_url)
        default_ports = {"http": 80, "https": 443}
        return (
            target.scheme == final.scheme
            and target.hostname == final.hostname
            and target.hostname is not None
            and (target.port or default_ports.get(target.scheme))
            == (final.port or default_ports.get(final.scheme))
        )
    except ValueError:
        return False


async def _inspect_response(
    response: Any, target_url: str
) -> tuple[bool, int | None, bool, str | None]:
    raw_status = getattr(response, "status", None)
    raw_url = getattr(response, "url", None)
    status = raw_status if isinstance(raw_status, int) else None
    final_url = raw_url if isinstance(raw_url, str) else None
    body = await response.text()
    body_nonempty = bool(body.strip())
    accepted = (
        status is not None
        and 200 <= status < 300
        and final_url is not None
        and _same_origin(target_url, final_url)
        and body_nonempty
        and _challenge_type(body) is None
    )
    return accepted, status, body_nonempty, final_url


class PlaywrightDriver(BrowserDriver):
    """Own every browser resource created during a maintenance capture."""

    def __init__(
        self,
        *,
        executable_path: str | None,
        headless: bool,
        proxy_url: str | None,
        navigation_timeout_ms: int,
        observe_delay_ms: int,
        ignore_https_errors: bool = False,
        playwright_factory: Callable[[], Any] | None = None,
    ) -> None:
        self._executable_path = executable_path
        self._headless = headless
        self._proxy_url = proxy_url
        self._navigation_timeout_ms = navigation_timeout_ms
        self._observe_delay_ms = observe_delay_ms
        self._ignore_https_errors = ignore_https_errors
        self._playwright_factory = playwright_factory
        self._playwright: Any | None = None
        self._browser: Any | None = None
        self._context: Any | None = None
        self._page: Any | None = None
        self._response: Any | None = None
        self._url: str | None = None
        self._accepted_http_status: int | None = None
        self._accepted_body_nonempty = False
        self._accepted_url: str | None = None
        self._close_task: asyncio.Task[bool] | None = None
        self._close_error_reported = False
        self._sleep: Callable[[int], Any] = self._delay

    def __repr__(self) -> str:
        return (
            "PlaywrightDriver("
            f"headless={self._headless!r}, "
            f"navigation_timeout_ms={self._navigation_timeout_ms!r}, "
            f"observe_delay_ms={self._observe_delay_ms!r}, "
            "executable_path=[REDACTED], proxy_url=[REDACTED])"
        )

    @staticmethod
    async def _delay(milliseconds: int) -> None:
        await asyncio.sleep(milliseconds / 1000)

    @staticmethod
    def _default_playwright_factory() -> Any:
        module = importlib.import_module("playwright.async_api")
        return module.async_playwright()

    async def start(self) -> None:
        if self._playwright is not None:
            return
        if self._close_task is not None:
            await asyncio.shield(self._close_task)
            self._close_task = None
            self._close_error_reported = False
        try:
            factory = self._playwright_factory or self._default_playwright_factory
            self._playwright = await factory().start()
            launch_options: dict[str, Any] = {"headless": self._headless}
            if self._executable_path is not None:
                launch_options["executable_path"] = self._executable_path
            if self._proxy_url is not None:
                launch_options["proxy"] = {"server": self._proxy_url}
            self._browser = await self._playwright.chromium.launch(**launch_options)
            context_options = (
                {"ignore_https_errors": True} if self._ignore_https_errors else {}
            )
            self._context = await self._browser.new_context(**context_options)
            self._page = await self._context.new_page()
        except DriverCapabilityError:
            await self._close_resources(suppress_errors=True)
            raise
        except Exception:
            await self._close_resources(suppress_errors=True)
            raise BrowserDriverError("startup") from None

    async def navigate(self, url: str) -> None:
        if self._page is None:
            raise BrowserDriverError("navigation before startup")
        try:
            self._response = await self._page.goto(
                url, timeout=self._navigation_timeout_ms, wait_until="domcontentloaded"
            )
            self._url = url
            self._accepted_http_status = None
            self._accepted_body_nonempty = False
            self._accepted_url = None
        except Exception:
            raise BrowserDriverError("navigation") from None

    async def observe(self) -> BrowserObservation:
        if self._page is None or self._context is None:
            raise BrowserDriverError("observation before startup")
        try:
            await self._sleep(self._observe_delay_ms)
            html = await self._page.content()
            cookies = _cookie_values(await self._context.cookies())
            status = getattr(self._response, "status", None)
            challenge_type = _challenge_type(html)
            observation = BrowserObservation(
                http_status=status if isinstance(status, int) else None,
                challenge_observed=challenge_type is not None,
                challenge_type=challenge_type,
                html=html,
                cookies=cookies,
                tokens={},
                proxy_url=self._proxy_url,
                accepted_http_status=self._accepted_http_status,
                accepted_body_nonempty=self._accepted_body_nonempty,
                accepted_url=self._accepted_url,
            )
            return BrowserObservation(
                http_status=observation.http_status,
                challenge_observed=observation.challenge_observed,
                challenge_type=observation.challenge_type,
                html=observation.html,
                cookies=observation.cookies,
                tokens=observation.tokens,
                proxy_url=observation.proxy_url,
                accepted_http_status=observation.accepted_http_status,
                accepted_body_nonempty=observation.accepted_body_nonempty,
                accepted_url=observation.accepted_url,
                artifacts={"capture-summary.json": _summary(observation)},
            )
        except Exception:
            raise BrowserDriverError("observation") from None

    async def run_acceptance_oracle(self, oracle: AcceptanceOracle) -> bool:
        if oracle.kind != "cookie":
            raise DriverCapabilityError(
                "Generic token acceptance is unsupported without a target-specific token receiver"
            )
        if self._context is None or self._url is None:
            raise BrowserDriverError("acceptance before navigation")
        request = getattr(self._context, "request", None)
        if request is None:
            raise BrowserDriverError("acceptance")
        # BrowserContext.request is owned by the context and must stay usable
        # for subsequent acceptance retries; the context disposes it on close.
        try:
            self._accepted_http_status = None
            self._accepted_body_nonempty = False
            self._accepted_url = None
            records = await self._context.cookies(self._url)
            cookies = _cookie_values(records, self._url)
            if oracle.name not in cookies:
                return False
            response = await request.get(
                self._url,
                timeout=self._navigation_timeout_ms,
                max_redirects=10,
            )
            accepted, status, body_nonempty, final_url = await _inspect_response(
                response, self._url
            )
            self._accepted_http_status = status
            self._accepted_body_nonempty = body_nonempty
            self._accepted_url = final_url
            return accepted
        except Exception:
            raise BrowserDriverError("acceptance") from None

    async def run_negative_control(self) -> bool:
        if self._browser is None or self._url is None:
            raise BrowserDriverError("negative control before navigation")
        context: Any | None = None
        request: Any | None = None
        try:
            # A new context has independent cookie/storage state; never copy
            # clearance or any other current-context state into this control.
            context = await self._browser.new_context(
                **({"ignore_https_errors": True} if self._ignore_https_errors else {})
            )
            request = getattr(context, "request", None)
            if request is None:
                raise BrowserDriverError("negative control")
            response = await request.get(
                self._url,
                timeout=self._navigation_timeout_ms,
                max_redirects=10,
            )
            accepted, _, _, _ = await _inspect_response(response, self._url)
            return accepted
        except BrowserDriverError:
            raise
        except Exception:
            raise BrowserDriverError("negative control") from None
        finally:
            if request is not None:
                await self._dispose_request(request)
            if context is not None:
                try:
                    await context.close()
                except Exception:
                    # Preserve an in-flight oracle result/error; cleanup of the
                    # fresh context has still been attempted exactly once.
                    pass

    @staticmethod
    async def _dispose_request(request: Any) -> None:
        try:
            await request.dispose()
        except Exception:
            # Request disposal must not replace a sanitized browser result.
            pass

    async def _close_resources(self, *, suppress_errors: bool) -> bool:
        failed = False
        resources = (
            ("_page", "close"),
            ("_context", "close"),
            ("_browser", "close"),
            ("_playwright", "stop"),
        )
        for attribute, operation in resources:
            resource = getattr(self, attribute)
            if resource is None:
                continue
            try:
                await getattr(resource, operation)()
            except Exception:
                failed = True
            finally:
                setattr(self, attribute, None)
        self._response = None
        if failed and not suppress_errors:
            raise BrowserDriverError("cleanup")
        return failed

    async def close(self) -> None:
        if self._close_task is None:
            self._close_task = asyncio.create_task(
                self._close_resources(suppress_errors=True)
            )
        failed = await asyncio.shield(self._close_task)
        if failed and not self._close_error_reported:
            self._close_error_reported = True
            raise BrowserDriverError("cleanup")


def create_driver(
    *,
    executable_path: str | None = None,
    headless: bool = True,
    proxy_url: str | None = None,
    navigation_timeout_ms: int = 30000,
    observe_delay_ms: int = 1000,
    ignore_https_errors: bool = False,
    playwright_factory: Callable[[], Any] | None = None,
) -> BrowserDriver:
    """Create a lazy real driver; the factory is an offline-test seam only."""
    if playwright_factory is None:
        try:
            importlib.import_module("playwright")
        except (ImportError, ModuleNotFoundError):
            raise DriverCapabilityError(
                "Browser capture requires the optional Playwright maintenance driver; "
                "install and configure it explicitly. Production capture is unavailable."
            ) from None
    return PlaywrightDriver(
        executable_path=executable_path,
        headless=headless,
        proxy_url=proxy_url,
        navigation_timeout_ms=navigation_timeout_ms,
        observe_delay_ms=observe_delay_ms,
        ignore_https_errors=ignore_https_errors,
        playwright_factory=playwright_factory,
    )
