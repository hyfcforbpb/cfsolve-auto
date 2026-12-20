"""Offline negative controls for protected-route native clearance claims."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest

from tools.profile_lab import native_route_matrix as matrix


class Cookie:
    name = "cf_clearance"
    value = "not-recorded"


class Clearance:
    cookies = [Cookie()]
    clearance = "not-recorded"


class Outcome:
    is_cleared = True
    is_token = False
    clearance = Clearance()
    token = None


class Response:
    status = 200
    content = b"ordinary protected page"
    url = "https://challenge.buytea.xyz/resources/js-protected"

    def text(self) -> str:
        return self.content.decode()


def fake_native(route: str, artifacts: tuple[str, ...]) -> Any:
    class Options:
        def __init__(self, *, sink: object = None, raw_sink: bool = False) -> None:
            assert sink is not None
            assert raw_sink is False
            self.sink = sink

    class Browser:
        @classmethod
        def impersonate(cls, profile: str) -> "Browser":
            return cls()

        async def solve(self, url: str, *, options: object) -> Outcome:
            assert url == matrix.ROUTES[route]["url"]
            for name in artifacts:
                options.sink.artifact(name, b"discarded")
            return Outcome()

        async def get_cleared(self, url: str, clearance: object) -> Response:
            return Response()

    return type("Native", (), {"Browser": Browser, "Options": Options})


def run(route: str, artifacts: tuple[str, ...]) -> dict[str, object]:
    return asyncio.run(
        matrix.run_route(route, "edge-158-windows", 120, _native=fake_native(route, artifacts))
    )


@pytest.mark.parametrize("route", ["home", "public"])
def test_open_control_never_counts_as_clearance(route: str) -> None:
    """A cookie and ordinary 200 on an open route must not become a protected pass."""
    result = run(route, ("page.html", "jsd-payload.json"))
    assert result["route_kind"] == "OPEN_CONTROL"
    assert result["status"] == "OPEN_CONTROL"
    assert result["protected_clearance"] is False
    assert result["clearance_claim_valid"] is False


def test_protected_route_rejects_cookie_without_fresh_challenge() -> None:
    """A fresh client returning an ordinary page and cookie is not challenge acceptance."""
    result = run("js-protected", ())
    assert result["route_kind"] == "PROTECTED"
    assert result["status"] == "NO_CURRENT_CHALLENGE"
    assert result["fresh_challenge_observed"] is False
    assert result["fresh_clearance_observed"] is False
    assert result["clearance_claim_valid"] is False


def test_protected_route_rejects_challenge_without_clearance_exchange() -> None:
    """Observing a challenge is insufficient if no current clearance exchange occurred."""
    result = run("js-protected", ("page.html",))
    assert result["status"] == "NO_CURRENT_CLEARANCE"
    assert result["fresh_challenge_observed"] is True
    assert result["fresh_clearance_observed"] is False
    assert result["clearance_claim_valid"] is False


def test_protected_route_requires_both_current_events_and_accepted_page() -> None:
    """The positive branch requires challenge, clearance exchange, and ordinary same-origin GET."""
    result = run("js-protected", ("page.html", "clearance-form.json"))
    assert result["status"] == "CLEARED"
    assert result["fresh_challenge_observed"] is True
    assert result["fresh_clearance_observed"] is True
    assert result["clearance_claim_valid"] is True


def test_jsd_exchange_is_accepted_only_on_protected_jsd_route() -> None:
    """A current JSD POST is clearance evidence only for the protected JSD endpoint."""
    result = run("js-protected", ("page.html", "jsd-payload.json"))
    assert result["status"] == "CLEARED"
    assert result["fresh_clearance_observed"] is True


def test_cli_open_control_is_not_a_success_exit(capsys: pytest.CaptureFixture[str]) -> None:
    """An open control cannot produce the zero exit reserved for protected clearance."""
    rc = matrix.main(
        ["--execute", "--route", "home"],
        _native=fake_native("home", ("page.html", "jsd-payload.json")),
    )
    assert rc == 1
    assert json.loads(capsys.readouterr().out)["status"] == "OPEN_CONTROL"
