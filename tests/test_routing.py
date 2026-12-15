"""Tests for route resolution: direct, system proxy, and named routes."""

from __future__ import annotations

import pytest

from cfsolve_auto.models import RouteIdentity
from cfsolve_auto.routing import RouteResolver


def test_direct_route_returns_direct_identity() -> None:
    resolver = RouteResolver()
    route = resolver.resolve("direct")
    assert route.kind == "direct"
    assert route.public_id == RouteIdentity.direct().public_id


def test_system_route_returns_named_identity() -> None:
    resolver = RouteResolver()
    route = resolver.resolve("system")
    assert route.kind == "named"
    assert route.public_id == RouteIdentity.named("system").public_id


def test_named_route_returns_named_identity() -> None:
    resolver = RouteResolver()
    route = resolver.resolve("named:my-proxy")
    assert route.kind == "named"
    assert route.public_id == RouteIdentity.named("my-proxy").public_id


def test_proxy_url_route_returns_proxy_identity() -> None:
    resolver = RouteResolver()
    route = resolver.resolve("http://proxy.example.com:8080")
    assert route.kind == "proxy"
    assert route.public_id == RouteIdentity.proxy("http://proxy.example.com:8080").public_id


def test_unknown_route_raises_value_error() -> None:
    resolver = RouteResolver()
    with pytest.raises(ValueError, match="unknown route"):
        resolver.resolve("unknown:foo")


def test_empty_route_raises_value_error() -> None:
    resolver = RouteResolver()
    with pytest.raises(ValueError, match="route must be non-empty"):
        resolver.resolve("")


def test_proxy_url_with_userinfo_raises_value_error() -> None:
    resolver = RouteResolver()
    with pytest.raises(ValueError, match="userinfo"):
        resolver.resolve("http://user:pass@proxy.example.com:8080")
