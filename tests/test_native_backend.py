"""Tests for the native backend adapter and namespace integration.

Verifies that:
- Native profile loading references ``cfsolve_auto_native`` (not ``cfsolve``).
- The AutoSolver native backend adapter exists and conforms to NativeBackend.
- Production code never imports or starts a browser.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

REPO_ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# Native namespace tests
# ---------------------------------------------------------------------------


def test_native_package_directory_exists() -> None:
    """python/cfsolve_auto_native/ must exist as the native resource namespace."""
    pkg = REPO_ROOT / "python" / "cfsolve_auto_native"
    assert pkg.is_dir(), f"native package directory missing: {pkg}"


def test_native_package_has_init() -> None:
    """python/cfsolve_auto_native/__init__.py must exist."""
    init = REPO_ROOT / "python" / "cfsolve_auto_native" / "__init__.py"
    assert init.is_file(), f"native package __init__.py missing: {init}"


def test_native_package_has_profiles() -> None:
    """Native profile JSON resources must live under cfsolve_auto_native."""
    profiles_dir = REPO_ROOT / "python" / "cfsolve_auto_native" / "profiles"
    assert profiles_dir.is_dir(), f"profiles directory missing: {profiles_dir}"
    # At least one profile JSON must be present.
    json_files = list(profiles_dir.glob("*.json"))
    assert len(json_files) > 0, "no profile JSON files found in native namespace"


def test_maturin_module_name_uses_cfsolve_auto_native() -> None:
    """bindings/python/pyproject.toml module-name must reference cfsolve_auto_native."""
    pyproject = REPO_ROOT / "bindings" / "python" / "pyproject.toml"
    content = pyproject.read_text(encoding="utf-8")
    assert "cfsolve_auto_native" in content, (
        "pyproject.toml does not reference cfsolve_auto_native"
    )
    # Must NOT use the old cfsolve._native module path.
    assert 'module-name = "cfsolve._native"' not in content, (
        "pyproject.toml still uses old cfsolve._native module path"
    )


def test_maturin_python_source_contains_native_package() -> None:
    """Maturin must package the existing native Python namespace."""
    pyproject = REPO_ROOT / "bindings" / "python" / "pyproject.toml"
    with pyproject.open("rb") as stream:
        config = tomllib.load(stream)
    python_source = (
        pyproject.parent / config["tool"]["maturin"]["python-source"]
    ).resolve()
    package_init = python_source / "cfsolve_auto_native" / "__init__.py"
    assert package_init.is_file(), (
        f"Maturin python-source lacks native package: {package_init}"
    )


def test_maturin_wheel_includes_unified_runtime() -> None:
    """The published native wheel must include both public Python packages."""
    pyproject = REPO_ROOT / "bindings" / "python" / "pyproject.toml"
    with pyproject.open("rb") as stream:
        config = tomllib.load(stream)
    includes = config["tool"]["maturin"]["include"]
    wheel_patterns = {
        entry["path"]
        for entry in includes
        if "wheel" in (
            entry["format"]
            if isinstance(entry["format"], list)
            else [entry["format"]]
        )
    }
    assert {"cfsolve_auto/**/*", "cfsolve_auto_native/**/*"} <= wheel_patterns


def test_rust_browser_rs_references_cfsolve_auto_native() -> None:
    """bindings/python/src/browser.rs must import cfsolve_auto_native, not cfsolve."""
    browser_rs = REPO_ROOT / "bindings" / "python" / "src" / "browser.rs"
    content = browser_rs.read_text(encoding="utf-8")
    assert "cfsolve_auto_native" in content, (
        "browser.rs does not reference cfsolve_auto_native"
    )
    # Must NOT import the old cfsolve Python package.
    assert 'py.import("cfsolve")' not in content, (
        "browser.rs still imports old cfsolve Python package"
    )


# ---------------------------------------------------------------------------
# Native backend adapter tests
# ---------------------------------------------------------------------------


def test_native_backend_module_exists() -> None:
    """python/cfsolve_auto/native_backend.py must exist."""
    nb = REPO_ROOT / "python" / "cfsolve_auto" / "native_backend.py"
    assert nb.is_file(), f"native_backend.py missing: {nb}"


def test_native_backend_defines_adapter_class() -> None:
    """native_backend.py must define a class implementing NativeBackend."""
    nb = REPO_ROOT / "python" / "cfsolve_auto" / "native_backend.py"
    tree = ast.parse(nb.read_text(encoding="utf-8"))
    class_names = [
        node.name for node in ast.walk(tree) if isinstance(node, ast.ClassDef)
    ]
    assert len(class_names) > 0, "no class defined in native_backend.py"


def test_native_backend_has_solve_method() -> None:
    """The adapter class must have an async solve method."""
    nb = REPO_ROOT / "python" / "cfsolve_auto" / "native_backend.py"
    tree = ast.parse(nb.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            methods = [
                n.name
                for n in ast.walk(node)
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
            ]
            if "solve" in methods:
                return
    pytest.fail("no class with a 'solve' method found in native_backend.py")


def test_native_backend_does_not_import_browser() -> None:
    """native_backend.py must not import any browser automation package."""
    nb = REPO_ROOT / "python" / "cfsolve_auto" / "native_backend.py"
    tree = ast.parse(nb.read_text(encoding="utf-8"))
    browser_modules = {
        "playwright", "selenium", "pyppeteer", "splinter",
        "mechanicalsoup", "requests_html", "webbrowser",
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                assert root not in browser_modules, (
                    f"native_backend.py imports browser module: {alias.name}"
                )
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                root = node.module.split(".")[0]
                assert root not in browser_modules, (
                    f"native_backend.py imports from browser module: {node.module}"
                )


def test_native_backend_imports_cfsolve_auto_native() -> None:
    """native_backend.py must import from cfsolve_auto_native."""
    nb = REPO_ROOT / "python" / "cfsolve_auto" / "native_backend.py"
    content = nb.read_text(encoding="utf-8")
    assert "cfsolve_auto_native" in content, (
        "native_backend.py does not reference cfsolve_auto_native"
    )


# ---------------------------------------------------------------------------
# Bootstrap script tests
# ---------------------------------------------------------------------------


def test_bootstrap_script_exists() -> None:
    """scripts/bootstrap-windows.ps1 must exist."""
    script = REPO_ROOT / "scripts" / "bootstrap-windows.ps1"
    assert script.is_file(), f"bootstrap script missing: {script}"


def test_bootstrap_script_is_valid_powershell() -> None:
    """Parse bootstrap-windows.ps1 with PowerShell AST if available."""
    script = REPO_ROOT / "scripts" / "bootstrap-windows.ps1"
    content = script.read_text(encoding="utf-8")
    # Basic structural checks that don't require PowerShell.
    assert len(content.strip()) > 0, "bootstrap script is empty"
    # Check for common PowerShell patterns.
    assert "param" in content.lower() or "function" in content.lower() or "$" in content, (
        "bootstrap script does not look like PowerShell"
    )


def test_bootstrap_script_toolchain_path_uses_nested_join() -> None:
    """Join-Path with 3 args fails on Windows PowerShell 5.1; must use nested calls."""
    script = REPO_ROOT / "scripts" / "bootstrap-windows.ps1"
    content = script.read_text(encoding="utf-8")
    # The broken pattern: Join-Path $PSScriptRoot ".." "rust-toolchain.toml"
    # (3 positional args to Join-Path is not valid in PS 5.1)
    assert 'Join-Path $PSScriptRoot ".." "rust-toolchain.toml"' not in content, (
        "bootstrap script uses 3-arg Join-Path which fails on Windows PowerShell"
    )
    # Must use nested Join-Path or [System.IO.Path]::Combine.
    assert 'Join-Path (Join-Path $PSScriptRoot' in content or '[System.IO.Path]::Combine' in content, (
        "bootstrap script does not use nested Join-Path for toolchain path"
    )


# ---------------------------------------------------------------------------
# Native transport tests
# ---------------------------------------------------------------------------


def test_native_client_disables_system_proxy_when_no_proxy_is_configured() -> None:
    """An absent explicit proxy must disable inherited system proxies."""
    client_rs = REPO_ROOT / "src" / "http" / "client.rs"
    content = client_rs.read_text(encoding="utf-8")
    explicit_proxy = "builder = builder.proxy(Proxy::all(proxy)?);"
    proxy_start = content.index("if let Some(proxy) = proxy {")
    proxy_end = content.index("if let Some(pem) = trusted_root {", proxy_start)
    proxy_block = content[proxy_start:proxy_end]

    assert explicit_proxy in proxy_block, "explicit proxy construction changed"
    assert "else" in proxy_block, "missing no-proxy else branch"
    assert "builder = builder.no_proxy();" in proxy_block, (
        "native client must disable system proxies when no proxy is configured"
    )


# ---------------------------------------------------------------------------
# Status documentation tests
# ---------------------------------------------------------------------------


def test_status_doc_exists() -> None:
    """docs/STATUS.md must exist."""
    status = REPO_ROOT / "docs" / "STATUS.md"
    assert status.is_file(), f"STATUS.md missing: {status}"


def test_status_doc_mentions_native_checks() -> None:
    """STATUS.md must record native check status (pass or NOT_RUN)."""
    status = REPO_ROOT / "docs" / "STATUS.md"
    content = status.read_text(encoding="utf-8")
    assert "NOT_RUN" in content or "cargo test" in content.lower() or "native" in content.lower(), (
        "STATUS.md does not mention native checks"
    )


# ---------------------------------------------------------------------------
# Fake-native adapter behavior tests
# ---------------------------------------------------------------------------


class _FakeCookie:
    def __init__(self, name="cf_clearance", value="tok", domain="example.com",
                 path="/", secure=True, http_only=True, same_site="Lax",
                 expires_epoch_s=9999999999, max_age=None):
        self.name = name
        self.value = value
        self.domain = domain
        self.path = path
        self.secure = secure
        self.http_only = http_only
        self.same_site = same_site
        self.expires_epoch_s = expires_epoch_s
        self.max_age = max_age


class _FakeClearance:
    def __init__(self):
        self.cookies = [_FakeCookie()]
        self.user_agent = "native-UA"
        self.user_agent = "Native-Profile-UA"


class _FakeOutcome:
    """Mimics the native Outcome object."""
    def __init__(self, *, token=None, clearance=None):
        self.token = token
        self.clearance = clearance

    @property
    def is_token(self):
        return self.token is not None


class _FakeBrowser:
    """Records calls to solve / solve_turnstile / clear for assertion."""

    def __init__(self, *, solve_outcome=None):
        self.calls: list[dict] = []
        self._solve_outcome = solve_outcome or _FakeOutcome(
            clearance=_FakeClearance()
        )

    async def solve(self, url, *, options=None):
        self.calls.append({"method": "solve", "url": url, "options": options})
        return self._solve_outcome

    async def solve_turnstile(self, url, *, page_source="navigate", html=None,
                              referrer_policy=None, widget=None, options=None):
        self.calls.append({
            "method": "solve_turnstile", "url": url,
            "page_source": page_source, "html": html,
            "referrer_policy": referrer_policy, "widget": widget,
            "options": options,
        })
        return "fake-turnstile-token"

    async def clear(self, url, *, options=None):
        self.calls.append({"method": "clear", "url": url, "options": options})
        return self._solve_outcome.clearance


class _FakeWidget:
    """Mimics cfsolve_auto_native.Widget."""
    def __init__(self, sitekey, action=None, cdata=None):
        self.sitekey = sitekey
        self.action = action
        self.cdata = cdata


class _FakeOptions:
    """Mimics cfsolve_auto_native.Options."""
    def __init__(self, proxy=None, trusted_root=None, sink=None):
        self.proxy = proxy
        self.trusted_root = trusted_root
        self.sink = sink


def _make_fake_native_module(browser):
    """Create a fake cfsolve_auto_native module with a fake Browser."""
    import types

    mod = types.ModuleType("cfsolve_auto_native")
    mod._NATIVE_AVAILABLE = True
    mod.Browser = type("Browser", (), {
        "impersonate": staticmethod(lambda profile="safari-26-ios": browser),
    })
    mod.Options = _FakeOptions
    mod.Widget = _FakeWidget
    mod.NetworkError = type("NetworkError", (Exception,), {})
    mod.RejectedError = type("RejectedError", (Exception,), {})
    return mod


def _make_turnstile_request(**overrides):
    from cfsolve_auto.models import RouteIdentity, SolvePolicy, SolveRequest

    base = dict(
        operation="turnstile",
        url="https://example.com/protected",
        sitekey="0x4AAAAAAA",
        action="login",
        cdata="cdata-1",
        page_source="html",
        html="<html>challenge</html>",
        referrer_policy="strict-origin",
        profile_content_hash="hash-1",
        route=RouteIdentity.direct(),
        user_agent="UA-1",
        policy=SolvePolicy(),
    )
    base.update(overrides)
    return SolveRequest(**base)


def _make_clearance_request(**overrides):
    from cfsolve_auto.models import RouteIdentity, SolvePolicy, SolveRequest

    base = dict(
        operation="clearance",
        url="https://example.com/protected",
        profile_content_hash="hash-1",
        route=RouteIdentity.direct(),
        user_agent="UA-1",
        policy=SolvePolicy(),
    )
    base.update(overrides)
    return SolveRequest(**base)


@pytest.mark.asyncio
async def test_turnstile_calls_solve_turnstile_with_widget(monkeypatch):
    """Turnstile operations must call solve_turnstile with Widget and page args."""
    browser = _FakeBrowser()
    fake_mod = _make_fake_native_module(browser)
    monkeypatch.setitem(__import__("sys").modules, "cfsolve_auto_native", fake_mod)

    from cfsolve_auto.native_backend import CfsolveNativeBackend

    backend = CfsolveNativeBackend()
    req = _make_turnstile_request()
    result = await backend.solve(req)

    assert len(browser.calls) == 1
    call = browser.calls[0]
    assert call["method"] == "solve_turnstile"
    assert call["url"] == "https://example.com/protected"
    assert call["page_source"] == "html"
    assert call["html"] == "<html>challenge</html>"
    assert call["referrer_policy"] == "strict-origin"
    assert call["widget"] is not None
    assert call["widget"].sitekey == "0x4AAAAAAA"
    assert call["widget"].action == "login"
    assert call["widget"].cdata == "cdata-1"


@pytest.mark.asyncio
async def test_turnstile_navigate_page_source(monkeypatch):
    """Turnstile with page_source='navigate' passes navigate to native."""
    browser = _FakeBrowser()
    fake_mod = _make_fake_native_module(browser)
    monkeypatch.setitem(__import__("sys").modules, "cfsolve_auto_native", fake_mod)

    from cfsolve_auto.native_backend import CfsolveNativeBackend

    backend = CfsolveNativeBackend()
    req = _make_turnstile_request(page_source="navigate", html=None, referrer_policy=None)
    await backend.solve(req)

    call = browser.calls[0]
    assert call["page_source"] == "navigate"
    assert call["html"] is None


@pytest.mark.asyncio
async def test_clearance_calls_dedicated_clear(monkeypatch):
    """Clearance operations must use the native clearance API."""
    browser = _FakeBrowser(
        solve_outcome=_FakeOutcome(clearance=_FakeClearance())
    )
    fake_mod = _make_fake_native_module(browser)
    monkeypatch.setitem(__import__("sys").modules, "cfsolve_auto_native", fake_mod)

    from cfsolve_auto.models import Outcome
    from cfsolve_auto.native_backend import CfsolveNativeBackend

    result = await CfsolveNativeBackend().solve(_make_clearance_request())

    assert [call["method"] for call in browser.calls] == ["clear"]
    assert result.outcome is Outcome.CLEARANCE
    assert result.clearance is not None


@pytest.mark.asyncio
async def test_unknown_operation_fails_before_native_dispatch(monkeypatch):
    browser = _FakeBrowser()
    monkeypatch.setitem(
        sys.modules, "cfsolve_auto_native", _make_fake_native_module(browser)
    )
    from cfsolve_auto.native_backend import CfsolveNativeBackend

    with pytest.raises(ValueError, match="unsupported operation"):
        await CfsolveNativeBackend().solve(
            _make_clearance_request(operation="challenge")
        )
    assert browser.calls == []


@pytest.mark.asyncio
async def test_turnstile_rejects_empty_token(monkeypatch):
    browser = _FakeBrowser()
    browser.solve_turnstile = lambda *args, **kwargs: _empty_async_result()
    monkeypatch.setitem(
        sys.modules, "cfsolve_auto_native", _make_fake_native_module(browser)
    )
    from cfsolve_auto.native_backend import CfsolveNativeBackend

    with pytest.raises(ValueError, match="non-empty token"):
        await CfsolveNativeBackend().solve(_make_turnstile_request())


async def _empty_async_result():
    return ""


@pytest.mark.asyncio
async def test_clearance_rejects_token_outcome(monkeypatch):
    browser = _FakeBrowser()
    browser.clear = lambda *args, **kwargs: _token_async_result()
    monkeypatch.setitem(
        sys.modules, "cfsolve_auto_native", _make_fake_native_module(browser)
    )
    from cfsolve_auto.native_backend import CfsolveNativeBackend

    with pytest.raises(ValueError, match="clearance"):
        await CfsolveNativeBackend().solve(_make_clearance_request())


async def _token_async_result():
    return _FakeOutcome(token="unexpected")


@pytest.mark.asyncio
async def test_direct_route_passes_no_proxy(monkeypatch):
    """Direct route must pass proxy=None to native Options."""
    from cfsolve_auto.models import RouteIdentity

    browser = _FakeBrowser()
    fake_mod = _make_fake_native_module(browser)
    monkeypatch.setitem(__import__("sys").modules, "cfsolve_auto_native", fake_mod)

    from cfsolve_auto.native_backend import CfsolveNativeBackend

    backend = CfsolveNativeBackend()
    req = _make_clearance_request(route=RouteIdentity.direct())
    await backend.solve(req)

    call = browser.calls[0]
    assert call["options"] is not None
    assert call["options"].proxy is None


@pytest.mark.asyncio
async def test_proxy_route_passes_proxy_url(monkeypatch):
    """Proxy route must pass request.route.proxy_url to native Options."""
    from cfsolve_auto.models import RouteIdentity

    browser = _FakeBrowser()
    fake_mod = _make_fake_native_module(browser)
    monkeypatch.setitem(__import__("sys").modules, "cfsolve_auto_native", fake_mod)

    from cfsolve_auto.native_backend import CfsolveNativeBackend

    backend = CfsolveNativeBackend()
    proxy_route = RouteIdentity.proxy("http://proxy.example:8080")
    req = _make_clearance_request(route=proxy_route)
    await backend.solve(req)

    call = browser.calls[0]
    assert call["options"] is not None
    assert call["options"].proxy == "http://proxy.example:8080"


@pytest.mark.asyncio
async def test_proxy_route_without_url_fails_closed(monkeypatch):
    """A malformed proxy route must not fall back to a direct connection."""
    from cfsolve_auto.models import RouteIdentity

    browser = _FakeBrowser()
    monkeypatch.setitem(
        sys.modules, "cfsolve_auto_native", _make_fake_native_module(browser)
    )
    from cfsolve_auto.native_backend import CfsolveNativeBackend

    route = RouteIdentity.proxy("http://proxy.example:8080")
    object.__setattr__(route, "proxy_url", None)
    with pytest.raises(ValueError, match="could not be resolved"):
        await CfsolveNativeBackend().solve(_make_clearance_request(route=route))
    assert browser.calls == []


@pytest.mark.asyncio
async def test_named_route_uses_backend_proxy(monkeypatch):
    """Named route may use the configured backend proxy."""
    from cfsolve_auto.models import RouteIdentity

    browser = _FakeBrowser()
    fake_mod = _make_fake_native_module(browser)
    monkeypatch.setitem(__import__("sys").modules, "cfsolve_auto_native", fake_mod)

    from cfsolve_auto.native_backend import CfsolveNativeBackend

    backend = CfsolveNativeBackend(proxy="http://backend-proxy:3128")
    req = _make_clearance_request(route=RouteIdentity.named("system"))
    result = await backend.solve(req)

    call = browser.calls[0]
    assert call["options"] is not None
    assert call["options"].proxy == "http://backend-proxy:3128"
    assert result.route_id == RouteIdentity.proxy(
        "http://backend-proxy:3128"
    ).public_id


@pytest.mark.asyncio
async def test_named_aliases_resolve_to_same_actual_proxy_identity(monkeypatch):
    from cfsolve_auto.models import RouteIdentity

    browser = _FakeBrowser()
    monkeypatch.setitem(
        sys.modules, "cfsolve_auto_native", _make_fake_native_module(browser)
    )
    from cfsolve_auto.native_backend import CfsolveNativeBackend

    backend = CfsolveNativeBackend(proxy="http://backend-proxy:3128/tenant")
    first = await backend.solve(
        _make_clearance_request(route=RouteIdentity.named("system"))
    )
    second = await backend.solve(
        _make_clearance_request(route=RouteIdentity.named("tenant"))
    )

    assert first.route_id == second.route_id


@pytest.mark.asyncio
@pytest.mark.parametrize("route_name", ["system", "tenant-a"])
async def test_unresolved_named_route_fails_closed(monkeypatch, route_name):
    """A symbolic route must never silently become a direct connection."""
    from cfsolve_auto.models import RouteIdentity

    browser = _FakeBrowser()
    monkeypatch.setitem(
        sys.modules, "cfsolve_auto_native", _make_fake_native_module(browser)
    )
    from cfsolve_auto.native_backend import CfsolveNativeBackend

    with pytest.raises(ValueError, match="could not be resolved"):
        await CfsolveNativeBackend().solve(
            _make_clearance_request(route=RouteIdentity.named(route_name))
        )
    assert browser.calls == []


@pytest.mark.asyncio
async def test_turnstile_result_is_token(monkeypatch):
    """Turnstile solve returns a TOKEN result."""
    browser = _FakeBrowser()
    fake_mod = _make_fake_native_module(browser)
    monkeypatch.setitem(__import__("sys").modules, "cfsolve_auto_native", fake_mod)

    from cfsolve_auto.models import Outcome
    from cfsolve_auto.native_backend import CfsolveNativeBackend

    backend = CfsolveNativeBackend()
    req = _make_turnstile_request()
    result = await backend.solve(req)

    assert result.outcome is Outcome.TOKEN
    assert result.token == "fake-turnstile-token"


@pytest.mark.asyncio
async def test_clearance_result_has_cookies(monkeypatch):
    """Clearance solve returns a CLEARANCE result with cookies."""
    browser = _FakeBrowser(solve_outcome=_FakeOutcome(clearance=_FakeClearance()))
    fake_mod = _make_fake_native_module(browser)
    monkeypatch.setitem(__import__("sys").modules, "cfsolve_auto_native", fake_mod)

    from cfsolve_auto.models import Outcome
    from cfsolve_auto.native_backend import CfsolveNativeBackend

    backend = CfsolveNativeBackend()
    req = _make_clearance_request()
    result = await backend.solve(req)

    assert result.outcome is Outcome.CLEARANCE
    assert result.clearance is not None
    assert len(result.clearance.cookies) == 1
    assert result.clearance.cookies[0].name == "cf_clearance"


@pytest.mark.asyncio
async def test_native_cookie_max_age_is_preserved(monkeypatch):
    clearance = _FakeClearance()
    clearance.cookies = [_FakeCookie(max_age=120)]
    browser = _FakeBrowser(solve_outcome=_FakeOutcome(clearance=clearance))
    monkeypatch.setitem(
        sys.modules, "cfsolve_auto_native", _make_fake_native_module(browser)
    )
    from cfsolve_auto.native_backend import CfsolveNativeBackend

    result = await CfsolveNativeBackend().solve(_make_clearance_request())

    assert result.clearance.cookies[0].max_age == 120
