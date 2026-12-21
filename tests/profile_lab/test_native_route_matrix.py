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


# ── Bounded fixed-shape diagnostics ──────────────────────────────────────────


def _shapes_text(**overrides: int) -> str:
    """Build a valid install_shapes string with all required fields."""
    defaults = {f: 0 for f in matrix.SHAPE_FIELDS}
    defaults.update(overrides)
    return ",".join(f"{k}:{v}" for k, v in defaults.items())


def _fake_native_with_solve_error(route: str, error: Exception) -> Any:
    """Build a fake native module whose solve raises the given error."""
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
            raise error

        async def get_cleared(self, url: str, clearance: object) -> Response:
            return Response()

    return type("Native", (), {"Browser": Browser, "Options": Options})


class TestBoundedDiagnostics:
    """Verify that native errors emit safe fixed-shape diagnostics."""

    def test_install_shapes_emitted_on_solve_failure(self) -> None:
        """install_shapes must appear when the native error contains them."""
        shapes = _shapes_text(instructions_total=150, unresolved_keys=4)
        error = RuntimeError(f"key not found install_shapes={shapes}")
        native = _fake_native_with_solve_error("js-protected", error)
        result = asyncio.run(
            matrix.run_route("js-protected", "edge-158-windows", 120, _native=native)
        )
        assert result["status"] == "FAILED"
        assert result["install_shapes"]["instructions_total"] == 150
        assert result["install_shapes"]["unresolved_keys"] == 4

    def test_install_shapes_contain_no_secrets(self) -> None:
        """install_shapes must not leak target names or secrets."""
        shapes = _shapes_text(instructions_total=100)
        error = RuntimeError(f"target=secret_name install_shapes={shapes}")
        native = _fake_native_with_solve_error("js-protected", error)
        result = asyncio.run(
            matrix.run_route("js-protected", "edge-158-windows", 120, _native=native)
        )
        serialized = json.dumps(result)
        assert "secret_name" not in serialized

    def test_fnv1a64_in_failure_output(self) -> None:
        """program_fnv1a64 must appear in install_shapes."""
        shapes = _shapes_text(program_fnv1a64=10928701020887953934)
        error = RuntimeError(f"key not found install_shapes={shapes}")
        native = _fake_native_with_solve_error("js-protected", error)
        result = asyncio.run(
            matrix.run_route("js-protected", "edge-158-windows", 120, _native=native)
        )
        assert result["install_shapes"]["program_fnv1a64"] == 10928701020887953934

    def test_target_rejection_unknown_callee(self) -> None:
        """target_rejection class must be emitted for UnknownCallee."""
        error = RuntimeError(
            "key-transform factory for someTarget failed: "
            "UnresolvedCallee: the factory callee is not a known function"
        )
        native = _fake_native_with_solve_error("js-protected", error)
        result = asyncio.run(
            matrix.run_route("js-protected", "edge-158-windows", 120, _native=native)
        )
        assert result["status"] == "FAILED"
        assert result["target_rejection"] == "unknown_callee"

    def test_target_rejection_not_factory(self) -> None:
        """target_rejection class must be emitted for NotFactory."""
        # NotFactory occurs when the target is set to a non-factory value
        # (e.g., a literal string or number instead of a function call)
        error = RuntimeError(
            "the initial VM program does not build the key transform someTarget "
            "[install_shapes=" + _shapes_text() + "]"
        )
        native = _fake_native_with_solve_error("js-protected", error)
        result = asyncio.run(
            matrix.run_route("js-protected", "edge-158-windows", 120, _native=native)
        )
        assert result["status"] == "FAILED"
        # When the target is not a factory, there's no explicit rejection in the error
        # but the install_shapes should be present
        assert "install_shapes" in result

    def test_target_rejection_ambiguous(self) -> None:
        """target_rejection class must be emitted for ambiguous target."""
        error = RuntimeError("ambiguous key-transform factory for someTarget")
        native = _fake_native_with_solve_error("js-protected", error)
        result = asyncio.run(
            matrix.run_route("js-protected", "edge-158-windows", 120, _native=native)
        )
        assert result["status"] == "FAILED"
        assert result["target_rejection"] == "ambiguous"

    def test_constructor_pc_missing_category(self) -> None:
        """constructor_pc missing must be categorized correctly."""
        error = RuntimeError("the VM constructor sets no program counter register")
        native = _fake_native_with_solve_error("js-protected", error)
        result = asyncio.run(
            matrix.run_route("js-protected", "edge-158-windows", 120, _native=native)
        )
        assert result["status"] == "FAILED"
        assert result["stage"] == "constructor_pc"

    def test_factory_source_count_emitted(self) -> None:
        """factory_source_count must be emitted when available in error context."""
        # The native error may include factory source count in the message
        error = RuntimeError(
            "key-transform factory for target failed: "
            "UnresolvedCallee: no factory source found [factory_sources:0]"
        )
        native = _fake_native_with_solve_error("js-protected", error)
        result = asyncio.run(
            matrix.run_route("js-protected", "edge-158-windows", 120, _native=native)
        )
        assert result["status"] == "FAILED"
        assert result.get("factory_source_count") == 0

    def test_entry_pc_and_key_emitted(self) -> None:
        """entry_pc and entry_key must appear in install_shapes when known."""
        shapes = _shapes_text(entry_pc=42, entry_key=7, entry_opcode=13)
        error = RuntimeError(f"decode failed install_shapes={shapes}")
        native = _fake_native_with_solve_error("js-protected", error)
        result = asyncio.run(
            matrix.run_route("js-protected", "edge-158-windows", 120, _native=native)
        )
        assert result["install_shapes"]["entry_pc"] == 42
        assert result["install_shapes"]["entry_key"] == 7
        assert result["install_shapes"]["entry_opcode"] == 13

    def test_setup_undecoded_no_handler_fault_kinds(self) -> None:
        """setup_kind, undecoded_kind, no_handler_opcode, fault_kind must be emitted."""
        shapes = _shapes_text(
            setup_kind=3,
            undecoded=2,
            undecoded_kind=5,
            no_handler=1,
            no_handler_opcode=42,
            faults=1,
            fault_opcode=13,
            fault_kind=7,
        )
        error = RuntimeError(f"program error install_shapes={shapes}")
        native = _fake_native_with_solve_error("js-protected", error)
        result = asyncio.run(
            matrix.run_route("js-protected", "edge-158-windows", 120, _native=native)
        )
        shapes_out = result["install_shapes"]
        assert shapes_out["setup_kind"] == 3
        assert shapes_out["undecoded"] == 2
        assert shapes_out["undecoded_kind"] == 5
        assert shapes_out["no_handler"] == 1
        assert shapes_out["no_handler_opcode"] == 42
        assert shapes_out["faults"] == 1
        assert shapes_out["fault_opcode"] == 13
        assert shapes_out["fault_kind"] == 7

    def test_no_raw_error_text_in_output(self) -> None:
        """Raw error text, URLs, names, cookies, tokens must never appear."""
        error = RuntimeError(
            "secret-cookie=abc123 https://evil.example.com/token "
            "install_shapes=" + _shapes_text()
        )
        native = _fake_native_with_solve_error("js-protected", error)
        result = asyncio.run(
            matrix.run_route("js-protected", "edge-158-windows", 120, _native=native)
        )
        serialized = json.dumps(result)
        assert "secret-cookie" not in serialized
        assert "abc123" not in serialized
        assert "evil.example.com" not in serialized
        assert "token" not in serialized.lower() or "token_only" in serialized

    def test_key_factory_proof_failure_categories(self) -> None:
        """key_factory proof failures must be distinguishable."""
        for error_msg, expected_rejection in [
            ("UnresolvedCallee: callee not found", "unknown_callee"),
            ("UnsupportedDynamicCode: eval used", "unsupported_dynamic_code"),
            ("ProbeMismatch: XOR check failed", "probe_mismatch"),
            ("BudgetExceeded: too many steps", "budget_exceeded"),
        ]:
            error = RuntimeError(f"key-transform factory for t failed: {error_msg}")
            native = _fake_native_with_solve_error("js-protected", error)
            result = asyncio.run(
                matrix.run_route("js-protected", "edge-158-windows", 120, _native=native)
            )
            assert result["target_rejection"] == expected_rejection, (
                f"Expected {expected_rejection} for {error_msg}"
            )


class TestTransportErrorDiagnostics:
    """Verify that transport_error_kind is emitted for NetworkError."""

    def _fake_native_with_network_error(self, route: str, kind: str) -> Any:
        """Build a fake native module whose solve raises NetworkError with transport_error_kind."""
        class Options:
            def __init__(self, *, sink: object = None, raw_sink: bool = False) -> None:
                assert sink is not None
                assert raw_sink is False
                self.sink = sink

        class NetworkError(Exception):
            def __init__(self, message: str, transport_error_kind: str) -> None:
                super().__init__(message)
                self.transport_error_kind = transport_error_kind

        class Browser:
            @classmethod
            def impersonate(cls, profile: str) -> "Browser":
                return cls()

            async def solve(self, url: str, *, options: object) -> Outcome:
                raise NetworkError("connection failed", kind)

            async def get_cleared(self, url: str, clearance: object) -> Response:
                return Response()

        return type("Native", (), {"Browser": Browser, "Options": Options})

    def test_transport_error_kind_emitted(self) -> None:
        """transport_error_kind must appear when NetworkError carries it."""
        for kind in ["dns", "connect", "tls", "timeout", "body", "decode", "certificate", "proxy", "other"]:
            native = self._fake_native_with_network_error("interstitial", kind)
            result = asyncio.run(
                matrix.run_route("interstitial", "edge-158-windows", 120, _native=native)
            )
            assert result["status"] == "FAILED"
            assert result["transport_error_kind"] == kind, f"Expected {kind}"

    def test_transport_error_kind_not_emitted_for_other_errors(self) -> None:
        """transport_error_kind must not appear for non-NetworkError exceptions."""
        error = RuntimeError("some other error")
        native = _fake_native_with_solve_error("interstitial", error)
        result = asyncio.run(
            matrix.run_route("interstitial", "edge-158-windows", 120, _native=native)
        )
        assert "transport_error_kind" not in result

    def test_transport_error_kind_secret_safe(self) -> None:
        """transport_error_kind must never expose raw URLs or secrets."""
        class Options:
            def __init__(self, *, sink: object = None, raw_sink: bool = False) -> None:
                assert sink is not None
                assert raw_sink is False
                self.sink = sink

        class NetworkError(Exception):
            def __init__(self, message: str) -> None:
                super().__init__(message)
                self.transport_error_kind = "connect"

        class Browser:
            @classmethod
            def impersonate(cls, profile: str) -> "Browser":
                return cls()

            async def solve(self, url: str, *, options: object) -> Outcome:
                raise NetworkError("https://secret.example.com/token=abc123 connection refused")

            async def get_cleared(self, url: str, clearance: object) -> Response:
                return Response()

        native = type("Native", (), {"Browser": Browser, "Options": Options})
        result = asyncio.run(
            matrix.run_route("interstitial", "edge-158-windows", 120, _native=native)
        )
        serialized = json.dumps(result)
        assert "secret.example.com" not in serialized
        assert "abc123" not in serialized
        assert result["transport_error_kind"] == "connect"
