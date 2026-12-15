"""Offline contract tests for the optional curl_cffi clearance adapter."""

from __future__ import annotations

import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

from cfsolve_auto.errors import ClearanceReplayRejected
from cfsolve_auto.models import Clearance, Cookie, RouteIdentity


class FakeCookies:
    def __init__(self) -> None:
        self.values: list[tuple[str, str, str, str, bool]] = []

    def set(self, name, value, domain="", path="/", secure=False) -> None:
        self.values.append((name, value, domain, path, secure))


class FakeSession:
    responses: list[SimpleNamespace] = []
    instances: list["FakeSession"] = []

    def __init__(self, **kwargs) -> None:
        self.init_kwargs = kwargs
        self.cookies = FakeCookies()
        self.calls: list[tuple[str, str, dict]] = []
        self.closed = False
        self.__class__.instances.append(self)

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        return self.responses.pop(0)

    def close(self) -> None:
        self.closed = True


@pytest.fixture(autouse=True)
def fake_curl(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch):
    if request.node.get_closest_marker("no_fake_curl"):
        yield None
        return
    FakeSession.responses = []
    FakeSession.instances = []
    fake_module = ModuleType("curl_cffi")
    fake_module.requests = SimpleNamespace(
        Session=FakeSession,
        Cookies=FakeCookies,
        RequestException=type("RequestException", (Exception,), {}),
    )
    monkeypatch.setitem(sys.modules, "curl_cffi", fake_module)
    yield FakeSession


def response(
    *,
    status: int = 200,
    url: str = "https://example.com/private/page?token=secret",
    headers: dict[str, str] | None = None,
    content: bytes = b"cleared",
) -> SimpleNamespace:
    return SimpleNamespace(
        status_code=status,
        url=url,
        headers=headers or {"Content-Type": "text/plain"},
        content=content,
    )


def clearance(*cookies: Cookie) -> Clearance:
    return Clearance(cookies=tuple(cookies), user_agent="Solved-User-Agent")


def cookie(
    *,
    domain: str = "example.com",
    path: str = "/private",
    secure: bool = True,
    expires: float | None = 4_000_000_000,
    max_age: float | None = None,
) -> Cookie:
    return Cookie(
        name="cf_clearance",
        value="cookie-secret",
        domain=domain,
        path=path,
        secure=secure,
        expires=expires,
        max_age=max_age,
    )


def client(route: RouteIdentity | None = None, **kwargs):
    from cfsolve_auto.curl_client import CurlClearanceClient

    return CurlClearanceClient(
        clearance(cookie()),
        profile="safari-26-ios",
        route=route or RouteIdentity.direct(),
        allow_approximate=True,
        clock=lambda: 1_000_000.0,
        **kwargs,
    )


def test_package_import_does_not_import_optional_curl_dependency() -> None:
    """A missing curl_cffi must not affect the existing package import."""
    root = Path(__file__).resolve().parent.parent
    code = (
        "import importlib.abc, sys\n"
        "class Block(importlib.abc.MetaPathFinder):\n"
        " def find_spec(self, name, path=None, target=None):\n"
        "  if name == 'curl_cffi' or name.startswith('curl_cffi.'):\n"
        "   raise ModuleNotFoundError(name)\n"
        "  return None\n"
        "sys.meta_path.insert(0, Block())\n"
        "import cfsolve_auto; "
        "assert not any(n == 'curl_cffi' or n.startswith('curl_cffi.') "
        "for n in sys.modules)"
    )
    subprocess.run(
        [sys.executable, "-I", "-c", "import sys; sys.path.insert(0, 'python'); " + code],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    )


def test_adapter_module_does_not_import_curl_until_constructed() -> None:
    """Importing the adapter's types must remain dependency-free."""
    root = Path(__file__).resolve().parent.parent
    code = (
        "import sys; "
        "sys.path.insert(0, 'python'); "
        "import cfsolve_auto.curl_client; "
        "assert not any(n == 'curl_cffi' or n.startswith('curl_cffi.') "
        "for n in sys.modules)"
    )
    subprocess.run(
        [sys.executable, "-I", "-c", code],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    )


def test_approximate_profile_is_rejected_by_default() -> None:
    """Silently treating a different TLS fingerprint as exact must fail."""
    from cfsolve_auto.curl_client import CurlClearanceClient

    with pytest.raises(ValueError, match="approximate"):
        CurlClearanceClient(clearance(), profile="safari-26-ios")
    assert FakeSession.instances == []


def test_unknown_profile_is_rejected_before_creating_a_session() -> None:
    """An arbitrary impersonation name must not be passed through."""
    from cfsolve_auto.curl_client import CurlClearanceClient

    with pytest.raises(ValueError, match="unsupported profile"):
        CurlClearanceClient(
            clearance(), profile="custom.json", allow_approximate=True
        )
    assert FakeSession.instances == []


def test_explicit_approximate_profile_is_visible_in_result() -> None:
    """Opting into an approximation must not erase its compatibility marker."""
    FakeSession.responses = [response()]
    result = client().get("https://example.com/private/page")

    assert result.profile_mapping.native == "safari-26-ios"
    assert result.profile_mapping.curl_cffi == "safari260_ios"
    assert result.profile_mapping.exact is False
    assert result.profile_mapping.approximate is True
    assert "approximate" in repr(result.profile_mapping)


def test_direct_route_disables_environment_proxies() -> None:
    """A direct solve must not become an environment-proxied replay."""
    FakeSession.responses = [response()]
    client(RouteIdentity.direct()).get("https://example.com/private/page")

    session = FakeSession.instances[0]
    assert session.init_kwargs["trust_env"] is False
    assert session.calls[0][2]["proxies"] == {"http": None, "https": None}


def test_proxy_route_reuses_the_exact_proxy_for_both_schemes() -> None:
    """A solved proxy route must not silently fall back to direct."""
    FakeSession.responses = [response()]
    route = RouteIdentity.proxy("http://proxy.example:8080")
    client(route).get("https://example.com/private/page")

    session = FakeSession.instances[0]
    assert session.init_kwargs["trust_env"] is False
    assert session.calls[0][2]["proxies"] == {
        "http": "http://proxy.example:8080",
        "https": "http://proxy.example:8080",
    }


def test_unresolved_named_route_is_rejected() -> None:
    """A route name alone cannot prove which egress route was used."""
    with pytest.raises(ValueError, match="named route"):
        client(RouteIdentity.named("system"))
    assert FakeSession.instances == []


@pytest.mark.parametrize(
    ("target", "expected_count"),
    [
        ("https://example.com/private/page", 1),
        ("https://sub.example.com/private/page", 1),
        ("https://notexample.com/private/page", 0),
        ("https://example.net/private/page", 0),
        ("https://example.com/other", 0),
        ("https://example.com/private", 1),
        ("https://example.com/private-other", 0),
        ("http://example.com/private/page", 0),
    ],
)
def test_cookie_domain_path_and_secure_scoping(target, expected_count) -> None:
    """Only cookies valid for this URL may enter the replay cookie jar."""
    FakeSession.responses = [response(url=target)]
    client().get(target)

    sent = FakeSession.instances[0].calls[0][2]["cookies"]
    assert len(sent.values) == expected_count
    if sent.values:
        assert sent.values == [
            ("cf_clearance", "cookie-secret", "example.com", "/private", True)
        ]
    assert FakeSession.instances[0].cookies.values == []


def test_expired_cookie_is_not_replayed() -> None:
    """An expired clearance must not be resurrected by the adapter."""
    FakeSession.responses = [response()]
    expired = clearance(cookie(expires=1_000))
    from cfsolve_auto.curl_client import CurlClearanceClient

    CurlClearanceClient(
        expired,
        profile="safari-26-ios",
        allow_approximate=True,
        clock=lambda: 2_000.0,
    ).get("https://example.com/private/page")

    assert FakeSession.instances[0].calls[0][2]["cookies"].values == []


@pytest.mark.parametrize("max_age", [0, -1])
def test_non_positive_max_age_cookie_is_not_replayed(max_age: float) -> None:
    """Max-Age <= 0 expires immediately, even with a future Expires attribute."""
    FakeSession.responses = [response()]
    expired = clearance(cookie(max_age=max_age))
    from cfsolve_auto.curl_client import CurlClearanceClient

    CurlClearanceClient(
        expired,
        profile="safari-26-ios",
        allow_approximate=True,
        clock=lambda: 1_000_000.0,
    ).get("https://example.com/private/page")

    assert FakeSession.instances[0].calls[0][2]["cookies"].values == []


def test_positive_max_age_without_receipt_time_fails_closed() -> None:
    """The adapter must not restart Max-Age from construction or request time."""
    from cfsolve_auto.curl_client import CurlClearanceClient

    with pytest.raises(ValueError, match="max_age.*receipt time"):
        CurlClearanceClient(
            clearance(cookie(max_age=60)),
            profile="safari-26-ios",
            allow_approximate=True,
            clock=lambda: 1_000_000.0,
        )

    session = FakeSession.instances[0]
    assert session.closed is True
    assert session.calls == []


def test_host_only_cookie_does_not_leak_to_subdomains() -> None:
    """A cookie without a Domain attribute is scoped to its exact host."""
    FakeSession.responses = [response()]
    host_only = clearance(cookie(domain=""))
    from cfsolve_auto.curl_client import CurlClearanceClient

    CurlClearanceClient(
        host_only,
        profile="safari-26-ios",
        allow_approximate=True,
        clock=lambda: 1_000_000.0,
        origin="https://example.com/private/page",
    ).get("https://sub.example.com/private/page")

    assert FakeSession.instances[0].calls[0][2]["cookies"].values == []


def test_response_excludes_sensitive_headers_and_raw_curl_objects() -> None:
    """Response metadata and repr must not expose replay credentials."""
    FakeSession.responses = [
        response(
            headers={
                "Content-Type": "text/plain",
                "Set-Cookie": "cf_clearance=new-secret",
                "Authorization": "Bearer response-secret",
                "Proxy-Authenticate": "secret",
            },
            content=b"body containing cookie-secret",
        )
    ]
    result = client().get("https://example.com/private/page")

    assert result.status_code == 200
    assert result.url == "https://example.com"
    assert result.headers == (("content-type", "text/plain"),)
    assert result.content == b"body containing cookie-secret"
    assert not hasattr(result, "cookies")
    assert not hasattr(result, "raw")
    rendered = repr(result)
    assert "cookie-secret" not in rendered
    assert "new-secret" not in rendered
    assert "response-secret" not in rendered
    assert "token=secret" not in rendered


def test_challenge_response_raises_typed_rejection_without_retry() -> None:
    """A remaining challenge is terminal for this single-shot adapter."""
    FakeSession.responses = [
        response(
            status=403,
            headers={"Content-Type": "text/html", "Server": "cloudflare"},
            content=b"<html>Just a moment... cf-chl challenge</html>",
        )
    ]

    with pytest.raises(ClearanceReplayRejected) as caught:
        client().get("https://example.com/private/page")

    assert caught.value.status_code == 403
    assert caught.value.url == "https://example.com"
    assert "cookie-secret" not in repr(caught.value)
    assert len(FakeSession.instances[0].calls) == 1


def test_client_uses_solved_user_agent_and_one_bounded_get() -> None:
    """The adapter sends the solved UA and does not follow redirect chains."""
    FakeSession.responses = [response()]
    result = client().get("https://example.com/private/page", timeout=3.5)

    method, url, kwargs = FakeSession.instances[0].calls[0]
    assert (method, url) == ("GET", "https://example.com/private/page")
    assert kwargs["headers"]["User-Agent"] == "Solved-User-Agent"
    assert kwargs["timeout"] == 3.5
    assert kwargs["allow_redirects"] is False
    assert kwargs["discard_cookies"] is True
    assert FakeSession.instances[0].init_kwargs["retry"] == 0
    assert result.status_code == 200


def test_each_request_uses_fresh_scoped_cookie_jar_and_discards_response_cookies() -> None:
    """Session state must not duplicate, revive, or accumulate cookies."""
    FakeSession.responses = [response(), response()]
    adapter = client()
    adapter.get("https://example.com/private/first")
    adapter.get("https://example.com/private/second")

    session = FakeSession.instances[0]
    first = session.calls[0][2]["cookies"]
    second = session.calls[1][2]["cookies"]
    assert first is not second
    assert first.values == second.values == [
        ("cf_clearance", "cookie-secret", "example.com", "/private", True)
    ]
    assert all(call[2]["discard_cookies"] is True for call in session.calls)
    assert session.cookies.values == []


def test_network_error_is_sanitized_and_has_no_exception_chain() -> None:
    """curl exceptions can retain requests and secrets; do not chain them."""
    from cfsolve_auto.errors import NetworkError

    error_type = sys.modules["curl_cffi"].requests.RequestException

    def fail(*args, **kwargs):
        raise error_type("request failed with cookie-secret")

    adapter = client()
    adapter._session.request = fail
    with pytest.raises(NetworkError) as caught:
        adapter.get("https://example.com/private/page?token=secret")

    assert caught.value.__cause__ is None
    assert caught.value.__suppress_context__ is True
    assert caught.value.__context__ is None
    assert str(caught.value) == "clearance replay network request failed"
    assert not hasattr(caught.value, "response")
    assert not hasattr(caught.value, "request")


def test_constructor_closes_session_when_cookie_validation_fails() -> None:
    """A late constructor validation error must release the owned handle."""
    from cfsolve_auto.curl_client import CurlClearanceClient

    with pytest.raises(ValueError, match="origin"):
        CurlClearanceClient(
            clearance(cookie(domain="")),
            profile="safari-26-ios",
            allow_approximate=True,
            clock=lambda: 1_000_000.0,
        )

    assert FakeSession.instances[0].closed is True


def test_missing_optional_dependency_has_install_guidance(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Construction, not package import, reports the optional extra."""
    monkeypatch.setitem(sys.modules, "curl_cffi", None)
    from cfsolve_auto.curl_client import CurlClearanceClient

    with pytest.raises(ImportError, match=r"cfsolve-auto\[curl\]"):
        CurlClearanceClient(
            clearance(cookie()),
            profile="safari-26-ios",
            allow_approximate=True,
            clock=lambda: 1_000_000.0,
        )


@pytest.mark.no_fake_curl
def test_real_curl_localhost_uses_scoped_fresh_jars() -> None:
    """Exercise real curl_cffi against loopback only, never a public target."""
    pytest.importorskip("curl_cffi")
    seen: list[dict[str, object]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen.append({
                "path": self.path,
                "cookie": self.headers.get("Cookie"),
                "user_agent": self.headers.get("User-Agent"),
            })
            body = b"local cleared"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Set-Cookie", "cf_clearance=response-poison; Path=/")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        from cfsolve_auto.curl_client import CurlClearanceClient

        local_clearance = clearance(
            cookie(domain="127.0.0.1", path="/", secure=False),
            Cookie(
                name="other",
                value="must-not-leak",
                domain="example.net",
                path="/",
                secure=False,
            ),
        )
        with CurlClearanceClient(
            local_clearance,
            profile="safari-26-ios",
            allow_approximate=True,
            clock=lambda: 1_000_000.0,
        ) as adapter:
            base = f"http://127.0.0.1:{server.server_port}"
            first = adapter.get(base + "/first")
            second = adapter.get(base + "/second")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    assert first.status_code == second.status_code == 200
    assert first.content == second.content == b"local cleared"
    assert seen == [
        {
            "path": "/first",
            "cookie": "cf_clearance=cookie-secret",
            "user_agent": "Solved-User-Agent",
        },
        {
            "path": "/second",
            "cookie": "cf_clearance=cookie-secret",
            "user_agent": "Solved-User-Agent",
        },
    ]


def test_close_releases_underlying_session() -> None:
    """The adapter owns and closes only the curl session it created."""
    adapter = client()
    adapter.close()
    adapter.close()

    assert FakeSession.instances[0].closed is True
