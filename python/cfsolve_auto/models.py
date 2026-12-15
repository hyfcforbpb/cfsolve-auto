"""Immutable domain models for the cfsolve-auto runtime.

All types are frozen dataclasses. Secret material (proxy credentials, full
tokens, cookie values) must never leak through ``repr`` or request identity.

``RouteIdentity.public_id`` is ``init=False`` and always derived inside
``__post_init__`` from non-credential route data. Callers cannot supply it —
Python raises ``TypeError`` on the unexpected keyword argument. Proxy URLs
are accepted only without userinfo; credentials belong in a separate secret
store.
"""

from __future__ import annotations

import enum
import hashlib
import math
from dataclasses import dataclass, field
from typing import Optional, Tuple
from urllib.parse import urlsplit, urlunsplit


class Outcome(str, enum.Enum):
    """Result kind produced by a solve attempt."""

    CLEARANCE = "clearance"
    TOKEN = "token"


def _derive_public_id(kind: str, discriminator: str) -> str:
    """Derive a stable, non-credential public identifier for a route."""
    material = f"cfsolve-route-v1\x00{kind}\x00{discriminator}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def _validate_proxy_url(proxy_url: str) -> None:
    """Reject proxy URLs that embed credentials (userinfo)."""
    parts = urlsplit(proxy_url)
    if parts.username is not None or parts.password is not None:
        raise ValueError(
            "proxy_url must not contain userinfo; store credentials separately"
        )
    if not parts.scheme or not parts.hostname:
        raise ValueError("proxy_url must include scheme and host")


def _proxy_discriminator(proxy_url: str) -> str:
    """Build route identity only from a validated, credential-free proxy URL."""
    parts = urlsplit(proxy_url)
    # Forward-proxy path/query can select a different upstream route.
    host = parts.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    authority = host
    if parts.port is not None:
        authority += f":{parts.port}"
    return urlunsplit(
        (parts.scheme.lower(), authority, parts.path, parts.query, "")
    )


@dataclass(frozen=True)
class RouteIdentity:
    """Stable identity of a network route.

    ``public_id`` is ``init=False`` and always derived inside
    ``__post_init__`` from non-credential route data (``kind`` +
    ``_discriminator``). Callers cannot supply it. ``proxy_url`` is optional,
    must not contain userinfo, and is excluded from ``repr`` and from request
    identity material.

    Use the factory constructors :meth:`direct`, :meth:`named`, or
    :meth:`proxy`.
    """

    kind: str = field(compare=False)
    _discriminator: str = field(default="", repr=False, compare=False)
    proxy_url: Optional[str] = field(default=None, repr=False, compare=False)
    public_id: str = field(init=False, default="")

    def __post_init__(self) -> None:
        if self.kind == "proxy":
            if not self.proxy_url:
                raise ValueError("proxy route requires proxy_url")
            _validate_proxy_url(self.proxy_url)
            # Never trust a manually supplied discriminator for a proxy route.
            object.__setattr__(
                self, "_discriminator", _proxy_discriminator(self.proxy_url)
            )
        elif self.kind == "direct":
            if self._discriminator or self.proxy_url is not None:
                raise ValueError(
                    "direct route requires an empty discriminator and no proxy_url"
                )
        elif self.kind == "named":
            if not self._discriminator:
                raise ValueError("route name must be non-empty")
            if self.proxy_url is not None:
                raise ValueError("named route must not have proxy_url")
        else:
            raise ValueError(f"unsupported route kind: {self.kind!r}")

        # Always derive — never trust caller input.
        derived = _derive_public_id(self.kind, self._discriminator)
        object.__setattr__(self, "public_id", derived)

    @staticmethod
    def direct() -> "RouteIdentity":
        """The direct (no-proxy) route."""
        return RouteIdentity(kind="direct", _discriminator="")

    @staticmethod
    def named(name: str) -> "RouteIdentity":
        """A named route (e.g. system proxy, profile-bound route)."""
        if not name:
            raise ValueError("route name must be non-empty")
        return RouteIdentity(kind="named", _discriminator=name)

    @staticmethod
    def proxy(proxy_url: str) -> "RouteIdentity":
        """A proxy route identified by its complete credential-free URL."""
        return RouteIdentity(kind="proxy", proxy_url=proxy_url)


@dataclass(frozen=True)
class Cookie:
    """A single HTTP cookie with all attributes preserved."""

    name: str
    value: str = field(repr=False)
    domain: str = ""
    path: str = "/"
    expires: Optional[float] = None
    secure: bool = False
    http_only: bool = False
    same_site: Optional[str] = None
    max_age: Optional[float] = field(default=None, kw_only=True)


@dataclass(frozen=True)
class Clearance:
    """A solved Cloudflare clearance: cookies plus the User-Agent used.

    ``native_handle`` is an opaque native Clearance when produced by the native
    backend. It preserves the exact solved session for ``get_cleared`` and is
    never serialized, hashed, or exposed through ``repr``.
    """

    cookies: Tuple[Cookie, ...]
    user_agent: str
    native_handle: Optional[object] = field(default=None, repr=False, compare=False)


@dataclass(frozen=True)
class SolvePolicy:
    """Per-request policy controlling timeout and retry budget."""

    timeout: float = 90.0
    attempts: int = 3

    def __post_init__(self) -> None:
        if math.isnan(self.timeout) or math.isinf(self.timeout):
            raise ValueError("timeout must be finite")
        if self.timeout <= 0:
            raise ValueError("timeout must be > 0")
        if not isinstance(self.attempts, int) or isinstance(self.attempts, bool):
            raise ValueError("attempts must be an integer")
        if not (1 <= self.attempts <= 3):
            raise ValueError("attempts must be in [1, 3]")


def _validate_solve_url(url: str) -> None:
    """Solve target URLs must not carry credentials."""
    parts = urlsplit(url)
    if parts.username is not None or parts.password is not None:
        raise ValueError("solve url must not contain userinfo")


@dataclass(frozen=True)
class SolveRequest:
    """A complete, immutable description of a solve operation.

    The fields here are the full input to ``request_key``. ``policy`` is
    intentionally excluded from identity: it controls execution, not the
    content of the solve.
    """

    operation: str
    url: str
    sitekey: Optional[str] = None
    action: Optional[str] = None
    cdata: Optional[str] = None
    page_source: Optional[str] = field(default=None, repr=False)
    html: Optional[str] = field(default=None, repr=False)
    referrer_policy: Optional[str] = None
    profile_content_hash: str = ""
    route: RouteIdentity = field(default_factory=RouteIdentity.direct)
    user_agent: str = ""
    policy: SolvePolicy = field(default_factory=SolvePolicy, compare=False)

    def __post_init__(self) -> None:
        if self.operation not in {"clearance", "turnstile"}:
            raise ValueError(f"unsupported operation: {self.operation!r}")
        _validate_solve_url(self.url)

    def __repr__(self) -> str:
        parts = urlsplit(self.url)
        origin = urlunsplit((parts.scheme, parts.netloc, "", "", ""))
        return (
            f"SolveRequest(operation={self.operation!r}, origin={origin!r}, "
            f"profile_content_hash={self.profile_content_hash!r}, "
            f"route={self.route!r}, user_agent={self.user_agent!r})"
        )


@dataclass(frozen=True)
class RecoveryMetadata:
    """Metadata about recovery actions taken during a solve."""

    attempts: int = 0
    recovered: bool = False


@dataclass(frozen=True)
class SolveResult:
    """Outcome of a solve. Exactly one of ``clearance``/``token`` is set."""

    outcome: Outcome
    clearance: Optional[Clearance] = None
    token: Optional[str] = field(default=None, repr=False)
    route_id: str = ""
    user_agent: str = ""
    profile_content_hash: str = ""
    recovery: RecoveryMetadata = field(default_factory=RecoveryMetadata)

    def __post_init__(self) -> None:
        if self.outcome == Outcome.CLEARANCE:
            if self.clearance is None or self.token is not None:
                raise ValueError("clearance outcome requires only clearance")
        elif self.outcome == Outcome.TOKEN:
            if not self.token or self.clearance is not None:
                raise ValueError("token outcome requires a non-empty token only")
        else:
            raise ValueError(f"unsupported outcome: {self.outcome!r}")
