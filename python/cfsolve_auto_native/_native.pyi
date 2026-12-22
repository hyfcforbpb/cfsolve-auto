import asyncio
from collections.abc import Sequence
from os import PathLike
from typing import Any, Literal, Protocol

class SinkProtocol(Protocol):
    def artifact(self, name: str, contents: bytes) -> None: ...
    def progress(self, message: str) -> None: ...

class CfSolveError(Exception): ...
class ConfigError(CfSolveError): ...
class NetworkError(CfSolveError): ...

class BlockedError(CfSolveError):
    status: int

class ChallengedError(CfSolveError):
    status: int

class NotChallengedError(CfSolveError): ...

class RejectedError(CfSolveError):
    stage: str

class SinkError(CfSolveError): ...
class UnsupportedError(CfSolveError): ...

class Options:
    proxy: str | None
    sink: SinkProtocol | None
    raw_sink: bool

    @property
    def trusted_root(self) -> bytes | None: ...
    @trusted_root.setter
    def trusted_root(self, value: bytes | bytearray | Sequence[int] | None) -> None: ...

    def __init__(
        self,
        proxy: str | None = None,
        trusted_root: bytes | bytearray | Sequence[int] | None = None,
        sink: SinkProtocol | None = None,
        raw_sink: bool = False,
    ) -> None: ...

class Widget:
    sitekey: str
    action: str | None
    cdata: str | None

    def __init__(
        self,
        sitekey: str,
        action: str | None = None,
        cdata: str | None = None,
    ) -> None: ...

class FetchedPage:
    url: str
    status: int
    html: str
    referrer_policy: str | None
    set_cookies: list[str]

    def __init__(
        self,
        url: str,
        status: int,
        html: str,
        referrer_policy: str | None = None,
        set_cookies: Sequence[str] = (),
    ) -> None: ...

class Cookie:
    @property
    def name(self) -> str: ...
    @property
    def value(self) -> str: ...
    @property
    def domain(self) -> str | None: ...
    @property
    def path(self) -> str | None: ...
    @property
    def http_only(self) -> bool: ...
    @property
    def secure(self) -> bool: ...
    @property
    def same_site(self) -> str | None: ...
    @property
    def max_age(self) -> int | None: ...
    @property
    def expires_epoch_s(self) -> int | None: ...

class PageDocument:
    @property
    def url(self) -> str: ...
    @property
    def status(self) -> int: ...
    @property
    def html(self) -> str: ...

class Clearance:
    @property
    def clearance(self) -> str: ...
    @property
    def cookies(self) -> list[Cookie]: ...
    @property
    def page(self) -> PageDocument: ...
    @property
    def user_agent(self) -> str | None: ...
    def cookie_dict(self) -> dict[str, str]: ...

class GetResponse:
    @property
    def url(self) -> str: ...
    @property
    def status(self) -> int: ...
    @property
    def headers(self) -> list[tuple[str, str]]: ...
    @property
    def content(self) -> bytes: ...
    def text(self) -> str: ...

class Outcome:
    @property
    def kind(self) -> Literal["token", "cleared"]: ...
    @property
    def token(self) -> str | None: ...
    @property
    def clearance(self) -> Clearance | None: ...
    @property
    def is_token(self) -> bool: ...
    @property
    def is_cleared(self) -> bool: ...

class CaptureProxy:
    @property
    def address(self) -> str: ...
    @property
    def out_dir(self) -> str: ...
    @property
    def ca_pem(self) -> str: ...
    @classmethod
    def start(
        cls,
        out_dir: str | PathLike[str],
        sites: Sequence[str] | None = None,
        listen: str = "127.0.0.1:0",
        ca_dir: str | PathLike[str] | None = None,
        upstream_proxy: str | None = None,
        base_profile: str | None = None,
    ) -> asyncio.Future[CaptureProxy]: ...
    def stop(self) -> asyncio.Future[None]: ...
    def __aenter__(self) -> CaptureProxy: ...
    def __aexit__(self, exc_type: Any, exc: Any, traceback: Any) -> asyncio.Future[None]: ...

def generate_profile(
    capture_dir: str | PathLike[str],
    output_path: str | PathLike[str] | None = None,
    base_profile: str | dict[str, Any] | None = None,
    worker_fetch_rejected: bool | None = None,
) -> tuple[str, str]: ...

class Browser:
    @classmethod
    def impersonate(cls, profile: str = "safari-26-ios") -> Browser: ...
    @classmethod
    def read(cls, path: str | PathLike[str]) -> Browser: ...
    @classmethod
    def from_json(
        cls,
        fingerprint: str | dict[str, Any],
        answers: str | dict[str, Any] | None = None,
        challenge_page_answers: str | dict[str, Any] | None = None,
    ) -> Browser: ...
    def solve_turnstile(
        self,
        url: str,
        page_source: Literal["navigate", "html", "blank"] = "navigate",
        html: str | None = None,
        referrer_policy: str | None = None,
        widget: Widget | None = None,
        options: Options | None = None,
    ) -> asyncio.Future[str]: ...
    def clear(
        self,
        url: str,
        options: Options | None = None,
    ) -> asyncio.Future[Clearance]: ...
    def clear_fetched(
        self,
        page: FetchedPage,
        options: Options | None = None,
    ) -> asyncio.Future[Clearance]: ...
    def clear_fetched_with_cookie_sources(
        self,
        page: FetchedPage,
        redirect_cookies: list[tuple[str, str]],
        options: Options | None = None,
    ) -> asyncio.Future[Clearance]: ...
    def solve(
        self,
        url: str,
        options: Options | None = None,
    ) -> asyncio.Future[Outcome]: ...
    def get_cleared(
        self,
        url: str,
        clearance: Clearance,
    ) -> asyncio.Future[GetResponse]: ...
    def get_cleared_unauthenticated(
        self,
        url: str,
        options: Options | None = None,
    ) -> asyncio.Future[GetResponse]: ...
    # Maintenance only: probe through the retained clearance client; returns an IP string.
    def has_jsd_clean_frame(self) -> bool: ...
    def probe_egress(
        self,
        url: str,
        clearance: Clearance,
    ) -> asyncio.Future[str]: ...
