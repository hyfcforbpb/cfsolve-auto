"""AutoSolver native backend adapter.

Bridges the high-level :class:`~cfsolve_auto.backend.NativeBackend` protocol
to the compiled ``cfsolve_auto_native`` Rust extension.  This module is the
single point where production code touches the native engine.

No browser automation packages are imported here — the Rust engine handles
all HTTP/TLS interaction natively.
"""

from __future__ import annotations

import logging
from dataclasses import replace
from typing import Any

from .backend import NativeBackend
from .errors import NetworkError, RejectedError
from .models import (
    Clearance,
    Cookie,
    Outcome,
    RecoveryMetadata,
    SolveRequest,
    RouteIdentity,
    SolveResult,
)

logger = logging.getLogger(__name__)


class _NativeClearanceOutcome:
    """Adapt native ``clear`` to the existing outcome conversion boundary."""

    is_token = False

    def __init__(self, clearance: Any) -> None:
        if clearance is None or not hasattr(clearance, "cookies"):
            raise ValueError("clearance operation returned an invalid clearance")
        self.clearance = clearance


class CfsolveNativeBackend:
    """Adapter that delegates solve requests to the cfsolve_auto_native Rust engine.

    Parameters
    ----------
    profile:
        Name of a built-in browser profile (e.g. ``"safari-26-ios"``) or a
        path to a custom profile JSON.  Defaults to ``"safari-26-ios"``.
    proxy:
        Optional proxy URL used for named/system routes when the request
        route does not carry its own proxy_url.
    """

    def __init__(
        self,
        *,
        profile: str = "safari-26-ios",
        proxy: str | None = None,
    ) -> None:
        self._profile = profile
        self._proxy = proxy
        self._browser: Any = None  # lazily initialised

    def _ensure_browser(self) -> Any:
        """Lazily create the native Browser instance."""
        if self._browser is not None:
            return self._browser

        try:
            import cfsolve_auto_native
        except ImportError as exc:
            raise ImportError(
                "cfsolve_auto_native is not available; "
                "build the native extension with maturin first"
            ) from exc

        if not cfsolve_auto_native._NATIVE_AVAILABLE:
            raise ImportError(
                "cfsolve_auto_native native extension is not compiled; "
                "run `maturin build --release -m bindings/python/Cargo.toml`"
            )

        self._browser = cfsolve_auto_native.Browser.impersonate(self._profile)
        return self._browser

    def _resolve_proxy(self, request: SolveRequest) -> str | None:
        """Determine the proxy URL for a request based on its route.

        - **direct**: always ``None`` (no proxy).
        - **proxy**: uses ``request.route.proxy_url``.
        - **named**: resolves through the backend-level ``self._proxy``;
          an unresolved named route is an error, never a direct route.
        """
        route = request.route
        if route.kind == "direct":
            return None
        if route.kind == "proxy" and route.proxy_url:
            return route.proxy_url
        if route.kind == "named" and self._proxy:
            return self._proxy
        raise ValueError(f"route {route.kind!r} could not be resolved to a proxy")

    def resolve_route(self, request: SolveRequest) -> SolveRequest:
        """Resolve a symbolic route before AutoSolver computes its identity."""
        proxy = self._resolve_proxy(request)
        if request.route.kind == "named":
            return replace(request, route=RouteIdentity.proxy(proxy))
        return request

    def _build_options(self, request: SolveRequest) -> Any:
        """Construct native Options with the correct proxy for this request."""
        import cfsolve_auto_native

        proxy = self._resolve_proxy(request)
        return cfsolve_auto_native.Options(proxy=proxy)

    async def solve(self, request: SolveRequest) -> SolveResult:
        """Execute a single native solve attempt via the Rust engine.

        For Turnstile operations (``operation == "turnstile"``), calls
        ``browser.solve_turnstile`` with a properly constructed ``Widget``
        and page arguments. Clearance operations call ``browser.clear``.
        """
        request = self.resolve_route(request)
        proxy = self._resolve_proxy(request)
        browser = self._ensure_browser()

        try:
            import cfsolve_auto_native

            options = cfsolve_auto_native.Options(proxy=proxy)

            if request.operation == "turnstile":
                token = await self._solve_turnstile(
                    browser, cfsolve_auto_native, request, options
                )
                return SolveResult(
                    outcome=Outcome.TOKEN,
                    token=token,
                    route_id=request.route.public_id,
                    user_agent=request.user_agent,
                    profile_content_hash=request.profile_content_hash,
                    recovery=RecoveryMetadata(),
                )

            native_clearance = await browser.clear(request.url, options=options)
            if getattr(native_clearance, "is_token", False):
                raise ValueError("clearance operation returned a non-clearance outcome")
            outcome = _NativeClearanceOutcome(native_clearance)
        except cfsolve_auto_native.NetworkError as exc:
            raise NetworkError(str(exc)) from exc
        except cfsolve_auto_native.RejectedError as exc:
            raise RejectedError(str(exc)) from exc

        return self._convert_outcome(outcome, request)

    async def get_cleared(self, url: str, clearance: Clearance) -> Any:
        """Use the exact native session that produced ``clearance``."""
        if clearance.native_handle is None:
            raise ValueError("clearance does not retain a native session")
        browser = self._ensure_browser()
        return await browser.get_cleared(url, clearance.native_handle)

    async def _solve_turnstile(
        self,
        browser: Any,
        native: Any,
        request: SolveRequest,
        options: Any,
    ) -> str:
        """Call ``browser.solve_turnstile`` with Widget and page arguments."""
        # Build the Widget from request fields.
        widget = None
        if request.sitekey is not None:
            widget = native.Widget(
                sitekey=request.sitekey,
                action=request.action,
                cdata=request.cdata,
            )

        # Determine page_source for the native call.
        page_source = request.page_source or "navigate"
        html = request.html
        referrer_policy = request.referrer_policy

        return await browser.solve_turnstile(
            request.url,
            page_source=page_source,
            html=html,
            referrer_policy=referrer_policy,
            widget=widget,
            options=options,
        )

    @staticmethod
    def _convert_outcome(outcome: Any, request: SolveRequest) -> SolveResult:
        """Convert a native Outcome into a domain SolveResult."""
        if outcome.is_token:
            return SolveResult(
                outcome=Outcome.TOKEN,
                token=outcome.token,
                route_id=request.route.public_id,
                user_agent=request.user_agent,
                profile_content_hash=request.profile_content_hash,
                recovery=RecoveryMetadata(),
            )

        # Clearance path.
        native_clearance = outcome.clearance
        cookies = tuple(
            Cookie(
                name=c.name,
                value=c.value,
                domain=c.domain or "",
                path=c.path or "/",
                secure=c.secure,
                http_only=c.http_only,
                same_site=c.same_site,
                expires=float(c.expires_epoch_s) if c.expires_epoch_s is not None else None,
                max_age=c.max_age,
            )
            for c in native_clearance.cookies
        )
        return SolveResult(
            outcome=Outcome.CLEARANCE,
            clearance=Clearance(
                cookies=cookies,
                user_agent=native_clearance.user_agent or request.user_agent,
                native_handle=native_clearance,
            ),
            route_id=request.route.public_id,
            user_agent=native_clearance.user_agent or request.user_agent,
            profile_content_hash=request.profile_content_hash,
            recovery=RecoveryMetadata(),
        )
