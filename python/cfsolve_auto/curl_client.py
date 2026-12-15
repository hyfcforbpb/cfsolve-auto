"""Optional, single-shot clearance replay using :mod:`curl_cffi`.

This module does not solve challenges. Importing it does not import curl_cffi;
constructing :class:`CurlClearanceClient` is the explicit opt-in boundary.
"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass, field
from typing import Callable, Tuple
from urllib.parse import urlsplit, urlunsplit

from .errors import ClearanceReplayRejected, NetworkError
from .models import Clearance, Cookie, RouteIdentity


@dataclass(frozen=True)
class ProfileMapping:
    """Declared relationship between native and curl_cffi fingerprints."""

    native: str
    curl_cffi: str
    exact: bool
    approximate: bool = field(init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "approximate", not self.exact)


@dataclass(frozen=True)
class CurlResponse:
    """A response detached from curl objects and credential-bearing headers.

    ``content`` is intentionally available for reading a cleared page, but is
    excluded from ``repr`` because application content can itself be secret.
    """

    status_code: int
    url: str
    headers: Tuple[Tuple[str, str], ...]
    content: bytes = field(repr=False)
    profile_mapping: ProfileMapping


# Neither built-in native profile has a demonstrated byte-for-byte curl_cffi
# equivalent. New mappings must state their fidelity rather than guessing.
_PROFILE_MAPPINGS = {
    "safari-26-ios": ProfileMapping(
        native="safari-26-ios", curl_cffi="safari260_ios", exact=False
    ),
    "chrome-149-linux": ProfileMapping(
        native="chrome-149-linux", curl_cffi="chrome150", exact=False
    ),
}
_SENSITIVE_HEADERS = frozenset({
    "authorization",
    "cookie",
    "proxy-authenticate",
    "proxy-authorization",
    "set-cookie",
    "www-authenticate",
})
_CHALLENGE_MARKERS = (
    b"cf-chl",
    b"cf_chl_",
    b"cdn-cgi/challenge-platform/",
    b"just a moment...",
    b"checking your browser before accessing",
)


def _public_url(url: str) -> str:
    """Retain only scheme and authority in diagnostic URLs."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    if parts.port is not None:
        host = f"{host}:{parts.port}"
    return urlunsplit((parts.scheme, host, "", "", ""))


def _request_parts(url: str) -> tuple[str, str, str]:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or parts.hostname is None:
        raise ValueError("clearance replay URL must be absolute HTTP(S)")
    if parts.username is not None or parts.password is not None:
        raise ValueError("clearance replay URL must not contain userinfo")
    return parts.scheme, parts.hostname.rstrip(".").lower(), parts.path or "/"


def _domain_matches(host: str, domain: str) -> bool:
    domain = domain.lstrip(".").rstrip(".").lower()
    return bool(domain) and (host == domain or host.endswith("." + domain))


def _path_matches(path: str, cookie_path: str) -> bool:
    if not cookie_path.startswith("/"):
        return False
    return (
        path == cookie_path
        or (
            path.startswith(cookie_path)
            and (cookie_path.endswith("/") or path[len(cookie_path)] == "/")
        )
    )


def _cookie_applies(
    cookie: Cookie,
    *,
    scheme: str,
    host: str,
    path: str,
    origin_host: str | None,
    now: float,
) -> bool:
    # Cookie has no receipt timestamp, so no Max-Age value is replayable:
    # non-positive values are expired and positive values fail construction.
    if cookie.max_age is not None:
        return False
    if cookie.expires is not None and cookie.expires <= now:
        return False
    if cookie.secure and scheme != "https":
        return False
    if not _path_matches(path, cookie.path or "/"):
        return False
    if cookie.domain:
        return _domain_matches(host, cookie.domain)
    return origin_host is not None and host == origin_host


def _is_challenge(
    status_code: int, headers: tuple[tuple[str, str], ...], body: bytes
) -> bool:
    """Conservative Cloudflare challenge detection, not generic 403 rejection."""
    header_map = {name: value.lower() for name, value in headers}
    server_is_cloudflare = "cloudflare" in header_map.get("server", "")
    content_type = header_map.get("content-type", "")
    if status_code not in (401, 403, 429, 503):
        return False
    if not server_is_cloudflare and "text/html" not in content_type:
        return False
    sample = body[:131_072].lower()
    return any(marker in sample for marker in _CHALLENGE_MARKERS)


class CurlClearanceClient:
    """Replay a solved clearance once, without solving, retries or redirects.

    Parameters are deliberately explicit. ``origin`` is required only when a
    cookie has an empty domain (a host-only cookie); it identifies the solved
    host. Named routes are rejected because their actual proxy is not carried
    by :class:`RouteIdentity`.
    """

    def __init__(
        self,
        clearance: Clearance,
        *,
        profile: str,
        route: RouteIdentity | None = None,
        allow_approximate: bool = False,
        origin: str | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        try:
            mapping = _PROFILE_MAPPINGS[profile]
        except KeyError as exc:
            raise ValueError(f"unsupported profile mapping: {profile!r}") from exc
        if not mapping.exact and not allow_approximate:
            raise ValueError(
                f"profile mapping {profile!r} is approximate; pass "
                "allow_approximate=True to accept a different TLS fingerprint"
            )

        route = route or RouteIdentity.direct()
        if route.kind == "direct":
            proxies = {"http": None, "https": None}
        elif route.kind == "proxy" and route.proxy_url:
            proxies = {"http": route.proxy_url, "https": route.proxy_url}
        elif route.kind == "named":
            raise ValueError(
                "named route cannot be replayed safely; resolve it to an "
                "explicit direct or proxy route first"
            )
        else:
            raise ValueError("route must be direct or carry an explicit proxy")

        origin_host = _request_parts(origin)[1] if origin is not None else None
        now = clock()
        self._clearance = clearance
        self._origin_host = origin_host
        self._clock = clock
        self._proxies = proxies
        self._profile_mapping = mapping
        self._closed = False

        try:
            from curl_cffi import requests
        except ImportError as exc:
            raise ImportError(
                "curl_cffi is optional; install cfsolve-auto[curl] to use "
                "CurlClearanceClient"
            ) from exc
        self._requests = requests
        self._session = requests.Session(
            impersonate=mapping.curl_cffi,
            trust_env=False,
            retry=0,
        )
        try:
            self._validate_cookies(clearance.cookies, now=now)
        except BaseException:
            self._session.close()
            self._closed = True
            raise

    def _validate_cookies(self, cookies: tuple[Cookie, ...], *, now: float) -> None:
        """Validate cookie lifetime and host-only scope before any request."""
        for cookie in cookies:
            if cookie.max_age is not None:
                if cookie.max_age <= 0:
                    continue
                raise ValueError(
                    "cannot replay cookie with positive max_age without a "
                    "reliable receipt time"
                )
            if cookie.expires is not None and cookie.expires <= now:
                continue
            if not cookie.domain and self._origin_host is None:
                raise ValueError("origin is required for host-only cookies")

    def _request_cookies(self, url_parts: tuple[str, str, str], now: float):
        """Build a fresh jar so response cookies never affect later requests."""
        scheme, host, path = url_parts
        jar = self._requests.Cookies()
        for cookie in self._clearance.cookies:
            if not _cookie_applies(
                cookie,
                scheme=scheme,
                host=host,
                path=path,
                origin_host=self._origin_host,
                now=now,
            ):
                continue
            domain = cookie.domain.lstrip(".") if cookie.domain else self._origin_host
            jar.set(
                cookie.name,
                cookie.value,
                domain=domain,
                path=cookie.path or "/",
                secure=cookie.secure,
            )
        return jar

    def get(self, url: str, *, timeout: float = 30.0) -> CurlResponse:
        """Perform exactly one GET; a challenge raises a typed rejection."""
        if self._closed:
            raise RuntimeError("curl clearance client is closed")
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout)
            or timeout <= 0
        ):
            raise ValueError("timeout must be a finite positive number")
        url_parts = _request_parts(url)
        cookies = self._request_cookies(url_parts, self._clock())
        try:
            raw = self._session.request(
                "GET",
                url,
                headers={"User-Agent": self._clearance.user_agent},
                cookies=cookies,
                proxies=self._proxies,
                timeout=timeout,
                allow_redirects=False,
                discard_cookies=True,
            )
        except self._requests.RequestException:
            failed = True
        else:
            failed = False
        if failed:
            raise NetworkError("clearance replay network request failed") from None
        headers = tuple(
            (str(name).lower(), str(value))
            for name, value in raw.headers.items()
            if str(name).lower() not in _SENSITIVE_HEADERS
        )
        content = bytes(raw.content)
        public_url = _public_url(str(raw.url))
        if _is_challenge(raw.status_code, headers, content):
            raise ClearanceReplayRejected(raw.status_code, public_url)
        return CurlResponse(
            status_code=raw.status_code,
            url=public_url,
            headers=headers,
            content=content,
            profile_mapping=self._profile_mapping,
        )

    def close(self) -> None:
        """Close the owned curl session; safe to call more than once."""
        if not self._closed:
            self._session.close()
            self._closed = True

    def __enter__(self) -> "CurlClearanceClient":
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.close()


__all__ = ["CurlClearanceClient", "CurlResponse", "ProfileMapping"]
