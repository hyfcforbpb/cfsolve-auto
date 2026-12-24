"""Pure-offline contracts for the fixed-target native BuyTea canary.

No local browser, network, or native extension is used.  Tests import the
module lazily so collection does not break unrelated tests when the module
does not yet exist.  Dependency injection via ``_native`` and
``_profile_loader`` avoids any ``sys.modules`` pollution.
"""

from __future__ import annotations

import asyncio
import importlib
import hashlib
import inspect
import json
import multiprocessing
from pathlib import Path
import re
import sys
import time
import zipfile
from typing import Any

import pytest


MODULE_PATH = "tools.profile_lab.native_buytea_canary"
FIXED_TARGET = "https://challenge.buytea.xyz/resources/js-protected"

EXPECTED_SHAPE_FIELDS = (
    "instructions_total",
    "initialization_instructions",
    "target_paths",
    "target_initialization",
    "target_window_writes",
    "target_direct_calls",
    "target_known_string_calls",
    "target_unresolved_values",
    "unresolved_keys",
    "program_bytes",
    "program_fnv1a64",
    "failures_total",
    "past_end",
    "undecoded",
    "undecoded_kind",
    "no_handler",
    "no_handler_opcode",
    "faults",
    "fault_opcode",
    "fault_kind",
    "too_many_paths",
    "depth_limited",
    "entry_pc",
    "entry_key",
    "instruction_paths",
    "returning",
    "next",
    "unfollowed",
    "throwing",
    "effects",
    "closures",
    "calls",
    "property_writes",
    "entry_opcode",
    "unfollowed_pc",
    "unfollowed_key",
    "unfollowed_kind",
    "setup_kind",
)


def _import_canary() -> Any:
    try:
        return importlib.import_module(MODULE_PATH)
    except ModuleNotFoundError:
        pytest.skip(f"{MODULE_PATH} not yet implemented")
        raise


def _shapes_text(**overrides: int) -> str:
    defaults = {f: 0 for f in EXPECTED_SHAPE_FIELDS}
    defaults.update(overrides)
    return ",".join(f"{k}:{v}" for k, v in defaults.items())


def _fake_native(
    *,
    solve_outcome: Any = None,
    solve_exc: Exception | None = None,
    from_json_exc: Exception | None = None,
    get_cleared_response: Any = None,
    get_cleared_exc: Exception | None = None,
    control_response: Any = None,
    control_exc: Exception | None = None,
    artifacts: tuple[str, ...] = ("jsd-payload.json",),
    native_clean_frame: bool = True,
    solve_delay: float = 0,
    get_cleared_delay: float = 0,
    control_delay: float = 0,
    constructor_delay: float = 0,
    cleanup_delay: float = 0,
) -> Any:
    """Build a fake native module with Browser and Options."""
    calls = {
        "constructions": 0,
        "candidate_solves": 0,
        "control_solves": 0,
        "candidate_gets": 0,
        "control_gets": 0,
        "browser_ids": [],
        "control_answers": "not-run",
        "solve_options": [],
        "cleanups": 0,
    }

    class FakeOptions:
        def __init__(
            self,
            proxy: object = None,
            *,
            sink: object = None,
            raw_sink: bool = True,
        ) -> None:
            self.proxy = proxy
            self.sink = sink
            self.raw_sink = raw_sink

    class FakeBrowser:
        def __init__(self, *, is_control: bool, profile: dict[str, Any]) -> None:
            self.is_control = is_control
            self.profile = profile
            calls["browser_ids"].append(id(self))

        @classmethod
        def from_json(cls, *args: object) -> "FakeBrowser":
            calls["constructions"] += 1
            if constructor_delay:
                time.sleep(constructor_delay)
            if from_json_exc is not None:
                raise from_json_exc
            answers = args[2] if len(args) > 2 else None
            is_control = answers is None
            if is_control:
                calls["control_answers"] = answers
            return cls(is_control=is_control, profile=args[0])

        def has_jsd_clean_frame(self) -> bool:
            return native_clean_frame

        async def solve(self, url: str, *, options: object) -> Any:
            calls["control_solves" if self.is_control else "candidate_solves"] += 1
            calls["solve_options"].append(options)
            if solve_delay:
                await asyncio.sleep(solve_delay)
            if solve_exc is not None:
                raise solve_exc
            if options.sink is not None:
                for name in artifacts:
                    options.sink.artifact(name, b"discard-me")
            return solve_outcome

        async def get_cleared(self, url: str, clearance: object) -> Any:
            assert not self.is_control
            calls["candidate_gets"] += 1
            if get_cleared_delay:
                await asyncio.sleep(get_cleared_delay)
            if get_cleared_exc is not None:
                raise get_cleared_exc
            return get_cleared_response

        async def get_cleared_unauthenticated(
            self, url: str, *, options: object = None,
        ) -> Any:
            assert self.is_control
            calls["control_gets"] += 1
            if control_delay:
                await asyncio.sleep(control_delay)
            if control_exc is not None:
                raise control_exc
            if control_response is not None:
                return control_response
            return _ok_response(
                status=403,
                body='<html>window._cf_chl_opt = {}</html>',
            )

        async def cleanup(self) -> None:
            if cleanup_delay:
                await asyncio.sleep(cleanup_delay)
            calls["cleanups"] += 1

    return type("FakeNative", (), {
        "Browser": FakeBrowser,
        "Options": FakeOptions,
        "calls": calls,
    })


def _cleared_outcome(clearance_value: str = "valid-clearance") -> Any:
    class FakeClearance:
        clearance = clearance_value
        cookies = [type("Cookie", (), {
            "name": "cf_clearance",
            "value": clearance_value,
        })()]
    return type("Outcome", (), {
        "is_cleared": True,
        "clearance": FakeClearance(),
    })()


def _ok_response(status: int = 200, body: str = "ordinary page") -> Any:
    return type("Response", (), {
        "status": status,
        "url": FIXED_TARGET,
        "text": lambda self: body,
    })()


def _loader() -> tuple[dict[str, Any], dict[str, Any]]:
    profile = {
        "engine": "webkit",
        "jsd_profile_note": "offline fake: headless capture; not target evidence",
        "jsd_clean_frame": {
            "properties": {
                "window": "object",
                "n.webdriver": {"boolean": True},
                "document": "object",
                "d.cookie": {"string": ""},
            }
        },
    }
    return profile, {"reference": "test"}


def _process_test_child(queue: Any, argv: list[str], mode: Any) -> None:
    if isinstance(mode, dict):
        if "payload" in mode:
            queue.put(mode["payload"])
            return
        if "marker" in mode:
            Path(mode["marker"]).write_text(mode["stage"], encoding="utf-8")
            time.sleep(30)
            return
    if mode == "queued_then_crash":
        queue.put({"exit_code": 0, "result": _process_success_result()})
        raise SystemExit(9)
    if mode == "valid":
        queue.put({"exit_code": 0, "result": _process_success_result()})
    elif mode == "offline_failure":
        queue.put({
            "exit_code": 2,
            "result": {
                "status": "FAILED",
                "category": "offline_preflight_failed",
                "stage": "06-first-post-loopback",
            },
        })
    elif mode == "invalid":
        queue.put({
            "exit_code": 0,
            "result": {"status": "CLEARED", "cookie": "secret-cookie-value"},
        })
    elif mode == "missing":
        return
    else:
        raise AssertionError(f"unknown test mode: {mode}")


def _process_success_result() -> dict[str, Any]:
    return {
        "status": "CLEARED",
        "negative_control": "PASS",
        "fresh_challenge_observed": True,
        "fresh_clearance_observed": True,
        "fresh_challenge_events": 1,
        "fresh_clearance_events": 1,
        "clearance_nonempty": True,
        "normal_page": True,
        "get_cleared_status": 200,
    }


# ── CLI fail-closed ─────────────────────────────────────────────────────────


class TestCliFailClosed:
    def test_no_execute_returns_2_and_observed_not_run(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        canary = _import_canary()
        rc = canary.main([])
        assert rc == 2
        assert "OBSERVED_NOT_RUN" in capsys.readouterr().out

    def test_invalid_timeout_returns_2(self, capsys: pytest.CaptureFixture[str]) -> None:
        canary = _import_canary()
        rc = canary.main(["--execute", "--timeout", "0"])
        assert rc == 2
        out = json.loads(capsys.readouterr().out)
        assert out["status"] == "FAILED"

        rc = canary.main(["--execute", "--timeout", "301"])
        assert rc == 2

    def test_execute_requires_offline_evidence_before_native(
        self, capsys: pytest.CaptureFixture[str],
    ) -> None:
        canary = _import_canary()
        native = _fake_native(
            solve_outcome=_cleared_outcome(),
            get_cleared_response=_ok_response(),
        )
        rc = canary.main(
            ["--execute"], _native=native, _profile_loader=_loader,
        )
        assert rc == 2
        result = json.loads(capsys.readouterr().out)
        assert result["status"] == "FAILED"
        assert result["category"] == "offline_preflight_failed"
        assert result["stage"] == "offline_evidence_required"
        assert native.calls["constructions"] == 0


# ── install_shapes parser ───────────────────────────────────────────────────


class TestInstallShapesParser:
    def test_valid_shapes_bare(self) -> None:
        canary = _import_canary()
        text = _shapes_text(instructions_total=100, unresolved_keys=5)
        result = canary.parse_install_shapes(f"error install_shapes={text}")
        assert result is not None
        assert result["instructions_total"] == 100
        assert result["unresolved_keys"] == 5
        assert len(result) == len(canary.SHAPE_FIELDS)

    def test_valid_shapes_bracketed_real_format(self) -> None:
        """Match the actual program.rs error: 'the initial ... [install_shapes=<all9>]'."""
        canary = _import_canary()
        text = _shapes_text(
            instructions_total=200,
            initialization_instructions=80,
            unresolved_keys=12,
        )
        msg = f"the initial VM program does not build the key transform someTransform [install_shapes={text}]"
        result = canary.parse_install_shapes(msg)
        assert result is not None
        assert result["instructions_total"] == 200
        assert result["initialization_instructions"] == 80
        assert result["unresolved_keys"] == 12
        assert len(result) == len(canary.SHAPE_FIELDS)

    def test_missing_field_returns_none(self) -> None:
        canary = _import_canary()
        partial = ",".join(f"{f}:0" for f in EXPECTED_SHAPE_FIELDS[:8])
        assert canary.parse_install_shapes(f"install_shapes={partial}") is None

    def test_unknown_field_returns_none(self) -> None:
        canary = _import_canary()
        text = _shapes_text() + ",extra:1"
        assert canary.parse_install_shapes(f"install_shapes={text}") is None

    def test_negative_value_returns_none(self) -> None:
        canary = _import_canary()
        text = _shapes_text(instructions_total=-1)
        assert canary.parse_install_shapes(f"install_shapes={text}") is None

    def test_out_of_order_returns_none(self) -> None:
        canary = _import_canary()
        fields = list(EXPECTED_SHAPE_FIELDS)
        fields[0], fields[1] = fields[1], fields[0]
        text = ",".join(f"{f}:0" for f in fields)
        assert canary.parse_install_shapes(f"install_shapes={text}") is None

    def test_trailing_junk_after_bracket_returns_none(self) -> None:
        """'[install_shapes=<all9>,] junk' must be rejected."""
        canary = _import_canary()
        text = _shapes_text()
        assert canary.parse_install_shapes(f"[install_shapes={text},] junk") is None

    def test_junk_immediately_after_closing_bracket_returns_none(self) -> None:
        """'[install_shapes=<all9>]junk' — valid prefix followed by junk must be rejected."""
        canary = _import_canary()
        text = _shapes_text()
        assert canary.parse_install_shapes(f"[install_shapes={text}]junk") is None

    def test_empty_and_none(self) -> None:
        canary = _import_canary()
        assert canary.parse_install_shapes("") is None
        assert canary.parse_install_shapes(None) is None

    def test_fnv1a64_field_parsed(self) -> None:
        """program_fnv1a64 is parsed as a large integer."""
        canary = _import_canary()
        text = _shapes_text(program_fnv1a64=10928701020887953934)
        result = canary.parse_install_shapes(f"install_shapes={text}")
        assert result is not None
        assert result["program_fnv1a64"] == 10928701020887953934

    def test_fnv1a64_zero_default(self) -> None:
        """Default _shapes_text includes program_fnv1a64:0."""
        canary = _import_canary()
        text = _shapes_text()
        result = canary.parse_install_shapes(f"install_shapes={text}")
        assert result is not None
        assert result["program_fnv1a64"] == 0


# ── Sanitization ────────────────────────────────────────────────────────────


class TestFlowShapesParser:
    def test_anyhow_colon_delimited_flow_shapes(self) -> None:
        canary = _import_canary()
        text = ",".join(f"{field}:0" for field in canary.FLOW_SHAPE_FIELDS)
        parsed = canary.parse_flow_shapes(
            f"flow_shapes={text}: first payload template: field detail"
        )
        assert parsed == {field: 0 for field in canary.FLOW_SHAPE_FIELDS}

    def test_valid_flow_shapes_and_failure_output(self) -> None:
        canary = _import_canary()
        text = ",".join(
            f"{field}:{index}" for index, field in enumerate(canary.FLOW_SHAPE_FIELDS)
        )
        parsed = canary.parse_flow_shapes(f"first payload template [flow_shapes={text}]")
        assert parsed == {field: index for index, field in enumerate(canary.FLOW_SHAPE_FIELDS)}
        failure = canary._failure(ValueError(f"first payload template [flow_shapes={text}]"))
        assert failure["flow_shapes"] == parsed
        assert failure["stage"] == "payload_template"

    def test_missing_out_of_order_negative_and_trailing_junk_rejected(self) -> None:
        canary = _import_canary()
        fields = list(canary.FLOW_SHAPE_FIELDS)
        missing = ",".join(f"{field}:0" for field in fields[:-1])
        assert canary.parse_flow_shapes(f"flow_shapes={missing}") is None
        fields[0], fields[1] = fields[1], fields[0]
        reordered = ",".join(f"{field}:0" for field in fields)
        assert canary.parse_flow_shapes(f"flow_shapes={reordered}") is None
        valid = ",".join(f"{field}:0" for field in canary.FLOW_SHAPE_FIELDS)
        negative = valid.replace("send_anchors:0", "send_anchors:-1", 1)
        assert canary.parse_flow_shapes(f"flow_shapes={negative}") is None
        assert canary.parse_flow_shapes(f"[flow_shapes={valid}]junk") is None

    def test_install_shapes_still_rejects_colon_suffix(self) -> None:
        canary = _import_canary()
        text = _shapes_text()
        assert canary.parse_install_shapes(f"install_shapes={text}: suffix") is None

    def test_dispatch_shapes_and_failure_output(self) -> None:
        canary = _import_canary()
        text = ",".join(
            f"{field}:{index}" for index, field in enumerate(canary.DISPATCH_SHAPE_FIELDS)
        )
        message = f"run function calls no dispatch loop with the machine; dispatch_shapes={text}: suffix"
        parsed = canary.parse_dispatch_shapes(message)
        assert parsed == {field: index for index, field in enumerate(canary.DISPATCH_SHAPE_FIELDS)}
        failure = canary._failure(ValueError(message))
        assert failure["dispatch_shapes"] == parsed
        assert failure["stage"] == "dispatch_call"

    def test_dispatch_shapes_reject_partial_negative_and_junk(self) -> None:
        canary = _import_canary()
        fields = list(canary.DISPATCH_SHAPE_FIELDS)
        partial = ",".join(f"{field}:0" for field in fields[:-1])
        assert canary.parse_dispatch_shapes(f"dispatch_shapes={partial}") is None
        fields[0], fields[1] = fields[1], fields[0]
        reordered = ",".join(f"{field}:0" for field in fields)
        assert canary.parse_dispatch_shapes(f"dispatch_shapes={reordered}") is None
        valid = ",".join(f"{field}:0" for field in canary.DISPATCH_SHAPE_FIELDS)
        negative = valid.replace("calls:0", "calls:-1", 1)
        assert canary.parse_dispatch_shapes(f"dispatch_shapes={negative}") is None
        assert canary.parse_dispatch_shapes(f"[dispatch_shapes={valid}]junk") is None

    @pytest.mark.parametrize(
        ("message", "stage"),
        [
            ("the dispatch switch is not on a local", "dispatch_discriminant"),
            ("a dispatch case is not a number", "dispatch_case_label"),
            ("dispatch case 4 calls no handler", "dispatch_handler_call"),
            ("no handler function arbitrary", "dispatch_handler"),
            ("the dispatch loop has no switch", "dispatch_loop_shape"),
            ("the dispatch loop has no handler switch", "dispatch_handler_switch"),
            ("run function calls no dispatch loop with the machine", "dispatch_call"),
            ("dispatch case 4 calls no named handler", "dispatch_callee"),
            ("dispatch case 4 does not pass the machine to f", "dispatch_machine_argument"),
            ("dispatch case 4 passes a non-numeric constant to f", "dispatch_extra_argument"),
            ("dispatch cases call no handler", "dispatch_trailing_case"),
            ("opcode 4 has two dispatch cases", "dispatch_duplicate_opcode"),
            ("a dispatch case is not an opcode", "dispatch_opcode"),
            ("the VM class has no constructor", "constructor_missing"),
            ("the VM constructor keys 2 values by symbol", "constructor_symbols"),
            ("the VM constructor sets no program counter register", "constructor_pc"),
            ("the VM constructor sets no dispatch key register", "constructor_key"),
            ("the VM constructor sets no this.pc", "constructor_field_missing"),
            ("the VM constructor's this.pc is not a register", "constructor_field_type"),
            ("the VM's registers use 2 masks", "constructor_masks"),
            ("the dispatch loop has no array-dispatch call", "dispatch_array_call"),
            ("array table has spread element at index 3", "table_spread"),
            ("invalid table entry at index 4: not a function", "dispatch_table_entry"),
            ("table IY is reassigned", "table_reassigned"),
            ("table IY is mutated", "table_mutated"),
            ("table IY is not a local variable", "table_nonlocal"),
            ("table IY is not declared as a variable", "table_declaration"),
            ("table IY has no initializer", "table_initializer"),
            ("table IY is not initialized with an array literal", "table_not_array"),
            ("array table has elision at index 0", "table_elision"),
            ("array table has spread element at index 0", "table_spread"),
        ],
    )
    def test_dispatch_substages(self, message: str, stage: str) -> None:
        canary = _import_canary()
        assert canary.error_stage(ValueError(message)) == stage


class TestSanitization:
    def test_error_category_never_contains_raw_text(self) -> None:
        canary = _import_canary()
        secrets = [
            "cookie-secret", "token=abc", "https://evil.example.com",
            "cf_clearance=xyz", "raw-exception-body",
        ]
        for secret in secrets:
            cat = canary.categorize_error(RuntimeError(secret))
            assert secret not in cat

    def test_failure_output_has_no_secrets(self) -> None:
        canary = _import_canary()
        native = _fake_native(
            from_json_exc=RuntimeError("secret-target-name cookie=val"),
        )
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=10,
        )
        serialized = json.dumps(result)
        assert "secret-target-name" not in serialized
        assert "cookie=val" not in serialized


class TestFailureStages:
    def test_native_type_and_runner_stage_are_safe(self) -> None:
        canary = _import_canary()
        error = type("CfSolveError", (Exception,), {})(
            "the script installs no program runner secret-random-name"
        )
        native = _fake_native(from_json_exc=error)
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=10,
        )
        assert result["category"] == "CfSolveError"
        assert result["stage"] == "runner"
        assert "secret-random-name" not in json.dumps(result)

    def test_fixed_stage_labels(self) -> None:
        canary = _import_canary()
        for message, expected in [
            ("the VM class has no constructor", "constructor_missing"),
            ("the dispatch loop has no handler switch", "dispatch_handler_switch"),
            ("the initial VM program does not build the key transform x", "key_transform"),
            ("the script has no payload template", "payload_template"),
            ("expected one custom base64 alphabet", "codec"),
            ("unrelated private error", "unclassified"),
        ]:
            assert canary.error_stage(RuntimeError(message)) == expected


# ── Fake native success / failure ───────────────────────────────────────────


class TestRunCanary:
    def test_success_returns_cleared_with_safe_fields(self) -> None:
        canary = _import_canary()
        native = _fake_native(
            solve_outcome=_cleared_outcome(),
            get_cleared_response=_ok_response(),
        )
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=10,
        )
        assert result["status"] == "CLEARED"
        assert result["clearance_nonempty"] is True
        assert result["get_cleared_status"] == 200
        assert result["normal_page"] is True
        # Must not leak cookie names/values or body
        serialized = json.dumps(result)
        assert "valid-clearance" not in serialized
        assert "ordinary page" not in serialized

    def test_native_unavailable(self) -> None:
        canary = _import_canary()
        result = canary.run_canary(
            _native=None, _profile_loader=_loader, timeout=10,
        )
        assert result["status"] == "FAILED"
        assert result["category"] == "native_unavailable"

    def test_not_cleared(self) -> None:
        canary = _import_canary()
        outcome = type("Outcome", (), {"is_cleared": False, "clearance": None})()
        native = _fake_native(solve_outcome=outcome)
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=10,
        )
        assert result["status"] == "NOT_CLEARED"

    def test_empty_clearance_value(self) -> None:
        canary = _import_canary()
        native = _fake_native(
            solve_outcome=_cleared_outcome(clearance_value=""),
            get_cleared_response=_ok_response(),
        )
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=10,
        )
        assert result["status"] == "FAILED"
        assert result["category"] == "clearance_empty"

    def test_stale_cookie_without_current_challenge_is_rejected(self) -> None:
        """A cookie from no current sink sequence cannot satisfy freshness."""
        canary = _import_canary()
        native = _fake_native(
            solve_outcome=_cleared_outcome(),
            get_cleared_response=_ok_response(),
            artifacts=(),
        )
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=10,
        )
        assert result["status"] == "NO_CURRENT_CHALLENGE"
        assert result["fresh_challenge_observed"] is False
        assert result["fresh_clearance_observed"] is False
        assert native.calls["candidate_gets"] == 0
        assert native.calls["control_gets"] == 0

    def test_current_challenge_without_exchange_is_rejected(self) -> None:
        canary = _import_canary()
        native = _fake_native(
            solve_outcome=_cleared_outcome(),
            get_cleared_response=_ok_response(),
            artifacts=("page.html",),
        )
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=10,
        )
        assert result["status"] == "NO_CURRENT_CLEARANCE"
        assert result["fresh_challenge_observed"] is True
        assert result["fresh_clearance_observed"] is False
        assert native.calls["candidate_gets"] == 0
        assert native.calls["control_gets"] == 0

    def test_current_jsd_sequence_uses_body_discarding_sink(self) -> None:
        canary = _import_canary()
        native = _fake_native(
            solve_outcome=_cleared_outcome(),
            get_cleared_response=_ok_response(),
        )
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=10,
        )
        assert result["status"] == "CLEARED"
        assert result["fresh_challenge_observed"] is True
        assert result["fresh_clearance_observed"] is True
        options = native.calls["solve_options"]
        assert len(options) == 1
        assert options[0].sink is not None
        assert options[0].raw_sink is False
        assert options[0].sink.names == {"jsd-payload.json"}

    def test_missing_inline_clean_frame_fails_before_solve(self) -> None:
        canary = _import_canary()

        def no_frame() -> tuple[dict[str, Any], dict[str, Any]]:
            profile, answers = _loader()
            del profile["jsd_clean_frame"]
            return profile, answers

        native = _fake_native(
            solve_outcome=_cleared_outcome(),
            get_cleared_response=_ok_response(),
        )
        result = canary.run_canary(
            _native=native, _profile_loader=no_frame, timeout=10,
        )
        assert result["status"] == "FAILED"
        assert result["category"] == "profile_preflight_failed"
        assert result["stage"] == "profile_preflight"
        assert native.calls["candidate_solves"] == 0

    def test_path_clean_frame_and_untruthful_provenance_fail_closed(self) -> None:
        canary = _import_canary()
        for mutate in (
            lambda profile: profile.update(jsd_clean_frame="clean-frame.json"),
            lambda profile: profile.update(jsd_profile_note="headed capture"),
        ):
            def invalid() -> tuple[dict[str, Any], dict[str, Any]]:
                profile, answers = _loader()
                mutate(profile)
                return profile, answers

            native = _fake_native(
                solve_outcome=_cleared_outcome(),
                get_cleared_response=_ok_response(),
            )
            result = canary.run_canary(
                _native=native, _profile_loader=invalid, timeout=10,
            )
            assert result["category"] == "profile_preflight_failed"
            assert native.calls["candidate_solves"] == 0

    def test_packaged_native_browser_must_retain_clean_frame(self) -> None:
        canary = _import_canary()
        native = _fake_native(
            solve_outcome=_cleared_outcome(),
            get_cleared_response=_ok_response(),
            native_clean_frame=False,
        )
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=10,
        )
        assert result["category"] == "profile_preflight_failed"
        assert result["stage"] == "profile_preflight"
        assert native.calls["candidate_solves"] == 0

    def test_packaged_profile_digest_mismatch_fails_before_browser(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
    ) -> None:
        canary = _import_canary()
        profile, answers = _loader()
        source = tmp_path / "source.json"
        packaged = tmp_path / "packaged.json"
        answers_path = tmp_path / "answers.json"
        source.write_text(json.dumps(profile), encoding="utf-8")
        packaged.write_text(json.dumps({**profile, "engine": "different"}), encoding="utf-8")
        answers_path.write_text(json.dumps(answers), encoding="utf-8")
        monkeypatch.setattr(canary, "PROFILE_PATH", source)
        monkeypatch.setattr(canary, "PACKAGED_PROFILE_PATH", packaged, raising=False)
        monkeypatch.setattr(canary, "ANSWERS_PATH", answers_path)
        monkeypatch.delitem(sys.modules, "cfsolve_auto_native", raising=False)
        with pytest.raises(ValueError, match="packaged profile"):
            canary._default_profile_loader()

    def test_profile_digest_uses_imported_wheel_resource(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
    ) -> None:
        canary = _import_canary()
        profile, answers = _loader()
        source = tmp_path / "source.json"
        answers_path = tmp_path / "answers.json"
        wheel_root = tmp_path / "site-packages" / "cfsolve_auto_native"
        wheel_profile = wheel_root / "profiles" / "safari-26-ios.json"
        wheel_root.mkdir(parents=True)
        wheel_profile.parent.mkdir()
        source.write_text(json.dumps(profile), encoding="utf-8")
        wheel_profile.write_bytes(source.read_bytes())
        answers_path.write_text(json.dumps(answers), encoding="utf-8")
        monkeypatch.setattr(canary, "PROFILE_PATH", source)
        monkeypatch.setattr(canary, "ANSWERS_PATH", answers_path)
        monkeypatch.setattr(
            canary, "PACKAGED_PROFILE_PATH", tmp_path / "wrong-checkout-copy.json",
        )
        monkeypatch.setitem(
            sys.modules,
            "cfsolve_auto_native",
            type("InstalledNative", (), {"__file__": str(wheel_root / "__init__.py")}),
        )
        loaded_profile, loaded_answers = canary._default_profile_loader()
        assert loaded_profile == profile
        assert loaded_answers == answers

    def test_redirect_response_rejected(self) -> None:
        canary = _import_canary()
        native = _fake_native(
            solve_outcome=_cleared_outcome(),
            get_cleared_response=_ok_response(status=302),
        )
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=10,
        )
        assert result["status"] == "FAILED"

    def test_empty_body_rejected(self) -> None:
        canary = _import_canary()
        native = _fake_native(
            solve_outcome=_cleared_outcome(),
            get_cleared_response=_ok_response(body=""),
        )
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=10,
        )
        assert result["status"] == "FAILED"

    def test_challenge_page_body_rejected(self) -> None:
        """Response containing Cloudflare challenge markers is not a normal page."""
        canary = _import_canary()
        native = _fake_native(
            solve_outcome=_cleared_outcome(),
            get_cleared_response=_ok_response(
                body='<html>window._cf_chl_opt = {}</html>',
            ),
        )
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=10,
        )
        assert result["status"] == "FAILED"

    def test_cross_origin_response_rejected(self) -> None:
        canary = _import_canary()
        resp = type("Response", (), {
            "status": 200,
            "url": "https://evil.example.com/page",
            "text": lambda self: "ordinary",
        })()
        native = _fake_native(
            solve_outcome=_cleared_outcome(),
            get_cleared_response=resp,
        )
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=10,
        )
        assert result["status"] == "FAILED"


class TestGetClearedDiagnostics:
    def test_rejected_response_has_fixed_stage(self) -> None:
        canary = _import_canary()
        native = _fake_native(
            solve_outcome=_cleared_outcome(),
            get_cleared_response=_ok_response(status=503),
        )
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=10,
        )
        assert result == {
            "status": "FAILED",
            "category": "response_error",
            "stage": "get_cleared",
        }

    @pytest.mark.parametrize(
        "kind",
        ["dns", "connect", "tls", "timeout", "body", "decode", "certificate", "proxy", "other"],
    )
    def test_network_failure_has_fixed_stage_and_transport_kind(self, kind: str) -> None:
        """A GET failure must not be mislabeled as an unclassified solve failure."""
        canary = _import_canary()
        error = type("NetworkError", (Exception,), {})(
            "GET failed with cf_clearance=secret and https://evil.example.com/token"
        )
        error.transport_error_kind = kind
        native = _fake_native(
            solve_outcome=_cleared_outcome(),
            get_cleared_exc=error,
        )
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=10,
        )
        assert result["status"] == "FAILED"
        assert result["category"] == "NetworkError"
        assert result["stage"] == "get_cleared"
        assert result["transport_error_kind"] == kind
        assert native.calls["candidate_gets"] == 1
        assert native.calls["control_gets"] == 0
        serialized = json.dumps(result)
        assert "cf_clearance" not in serialized
        assert "secret" not in serialized
        assert "evil.example.com" not in serialized

    def test_timeout_has_get_cleared_stage_and_category(self) -> None:
        """A timeout after solving must be distinguishable from a solve timeout."""
        canary = _import_canary()
        native = _fake_native(
            solve_outcome=_cleared_outcome(),
            get_cleared_exc=TimeoutError("secret-timeout-detail"),
        )
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=10,
        )
        assert result == {
            "status": "FAILED",
            "category": "get_cleared_timeout",
            "stage": "get_cleared",
        }

    def test_unknown_transport_kind_is_omitted(self) -> None:
        """An unapproved diagnostic value must not become an output channel."""
        canary = _import_canary()
        error = type("NetworkError", (Exception,), {})("GET failed")
        error.transport_error_kind = "secret-cookie-value"
        native = _fake_native(
            solve_outcome=_cleared_outcome(),
            get_cleared_exc=error,
        )
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=10,
        )
        assert result["stage"] == "get_cleared"
        assert "transport_error_kind" not in result
        assert "secret-cookie-value" not in json.dumps(result)


class TestOverallDeadline:
    def test_python310_task_api_success(self, monkeypatch: pytest.MonkeyPatch) -> None:
        canary = _import_canary()
        monkeypatch.setattr(canary.asyncio, "current_task", lambda: object())
        native = _fake_native(
            solve_outcome=_cleared_outcome(),
            get_cleared_response=_ok_response(),
        )
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=10,
        )
        assert result["status"] == "CLEARED"

    def test_python310_task_api_outer_timeout(self, monkeypatch: pytest.MonkeyPatch) -> None:
        canary = _import_canary()
        monkeypatch.setattr(canary.asyncio, "current_task", lambda: object())
        native = _fake_native(
            solve_outcome=_cleared_outcome(),
            get_cleared_response=_ok_response(),
            solve_delay=0.05,
        )
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=0.01,
        )
        assert result["category"] == "overall_timeout"
        assert result["stage"] == "overall"

    def test_solve_candidate_and_control_share_one_budget(self) -> None:
        canary = _import_canary()
        native = _fake_native(
            solve_outcome=_cleared_outcome(),
            get_cleared_response=_ok_response(),
            solve_delay=0.04,
            get_cleared_delay=0.04,
            control_delay=0.04,
        )
        started = time.monotonic()
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=0.1,
        )
        assert time.monotonic() - started < 0.2
        assert result == {
            "status": "FAILED",
            "category": "overall_timeout",
            "stage": "overall",
        }
        assert native.calls["candidate_solves"] == 1
        assert native.calls["candidate_gets"] == 1
        assert native.calls["control_gets"] <= 1

    def test_constructor_is_inside_the_overall_budget(self) -> None:
        canary = _import_canary()
        native = _fake_native(
            solve_outcome=_cleared_outcome(),
            get_cleared_response=_ok_response(),
            constructor_delay=0.08,
        )
        started = time.monotonic()
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=0.02,
        )
        assert time.monotonic() - started < 0.1
        assert result["category"] == "overall_timeout"
        assert result["stage"] == "overall"
        assert native.calls["candidate_solves"] == 0

    def test_cleanup_is_inside_the_overall_budget(self) -> None:
        canary = _import_canary()
        native = _fake_native(
            solve_outcome=_cleared_outcome(),
            get_cleared_response=_ok_response(),
            cleanup_delay=0.04,
        )
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=0.05,
        )
        assert result["category"] == "overall_timeout"
        assert result["stage"] == "overall"
        assert native.calls["cleanups"] < 2


class TestSpawnedDeadline:
    @pytest.mark.parametrize("stage", ["constructor", "cleanup"])
    def test_stuck_native_stage_is_killed_by_parent_deadline(
        self, stage: str, tmp_path: Path,
    ) -> None:
        canary = _import_canary()
        runner = getattr(canary, "_run_spawned_attempt", None)
        assert callable(runner)
        marker = tmp_path / f"{stage}.started"
        started = time.monotonic()
        exit_code, result = runner(
            [],
            2,
            _child_target=_process_test_child,
            _child_mode={"stage": stage, "marker": str(marker)},
        )
        assert time.monotonic() - started < 6
        assert exit_code == 2
        assert result == {
            "status": "FAILED",
            "category": "overall_timeout",
            "stage": "overall",
        }
        assert marker.read_text(encoding="utf-8") == stage
        assert not multiprocessing.active_children()

    def test_spawned_result_is_sanitized(self) -> None:
        canary = _import_canary()
        runner = getattr(canary, "_run_spawned_attempt", None)
        assert callable(runner)
        exit_code, result = runner(
            [], 10, _child_target=_process_test_child, _child_mode="invalid",
        )
        assert exit_code == 2
        assert result["category"] == "process_result_invalid"
        assert "secret-cookie-value" not in json.dumps(result)

    def test_spawned_valid_result_uses_bounded_queue(self) -> None:
        canary = _import_canary()
        runner = getattr(canary, "_run_spawned_attempt", None)
        assert callable(runner)
        exit_code, result = runner(
            [], 10, _child_target=_process_test_child, _child_mode="valid",
        )
        assert exit_code == 0
        assert result == _process_success_result()
        assert not multiprocessing.active_children()

    @pytest.mark.parametrize(
        "field",
        [
            "status",
            "negative_control",
            "fresh_challenge_observed",
            "fresh_clearance_observed",
            "fresh_challenge_events",
            "fresh_clearance_events",
            "clearance_nonempty",
            "normal_page",
            "get_cleared_status",
        ],
    )
    def test_malformed_child_success_is_rejected(self, field: str) -> None:
        canary = _import_canary()
        result = _process_success_result()
        del result[field]
        exit_code, accepted = canary._run_spawned_attempt(
            [],
            10,
            _child_target=_process_test_child,
            _child_mode={"payload": {"exit_code": 0, "result": result}},
        )
        assert exit_code == 2
        assert accepted["category"] == "process_result_invalid"

    def test_queued_success_followed_by_nonzero_exit_is_rejected(self) -> None:
        canary = _import_canary()
        exit_code, result = canary._run_spawned_attempt(
            [], 10, _child_target=_process_test_child, _child_mode="queued_then_crash",
        )
        assert exit_code == 2
        assert result["category"] == "process_result_invalid"

    def test_spawned_preflight_failure_keeps_fixed_stage(self) -> None:
        canary = _import_canary()
        exit_code, result = canary._run_spawned_attempt(
            [], 10, _child_target=_process_test_child, _child_mode="offline_failure",
        )
        assert exit_code == 2
        assert result == {
            "status": "FAILED",
            "category": "offline_preflight_failed",
            "stage": "06-first-post-loopback",
        }

    def test_spawned_missing_result_fails_closed(self) -> None:
        canary = _import_canary()
        runner = getattr(canary, "_run_spawned_attempt", None)
        assert callable(runner)
        exit_code, result = runner(
            [], 10, _child_target=_process_test_child, _child_mode="missing",
        )
        assert exit_code == 2
        assert result["category"] == "process_result_missing"
        assert not multiprocessing.active_children()


class TestNegativeControl:
    def test_success_uses_one_isolated_bounded_control(self) -> None:
        """Candidate success alone must not satisfy the acceptance gate."""
        canary = _import_canary()
        native = _fake_native(
            solve_outcome=_cleared_outcome(),
            get_cleared_response=_ok_response(),
        )
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=10,
        )
        assert result["status"] == "CLEARED"
        assert result["negative_control"] == "PASS"
        assert native.calls["constructions"] == 2
        assert native.calls["candidate_solves"] == 1
        assert native.calls["control_solves"] == 0
        assert native.calls["candidate_gets"] == 1
        assert native.calls["control_gets"] == 1
        assert native.calls["control_answers"] is None
        assert len(set(native.calls["browser_ids"])) == 2

    def test_open_control_response_invalidates_candidate_success(self) -> None:
        """An ordinary same-origin page without clearance is an OPEN_CONTROL rejection."""
        canary = _import_canary()
        native = _fake_native(
            solve_outcome=_cleared_outcome(),
            get_cleared_response=_ok_response(),
            control_response=_ok_response(),
        )
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=10,
        )
        assert result["status"] == "FAILED"
        assert result["category"] == "negative_control_accepted"
        assert result["stage"] == "negative_control"
        assert result["negative_control"] == "FAIL"
        serialized = json.dumps(result)
        assert "valid-clearance" not in serialized
        assert "ordinary page" not in serialized

    def test_control_network_error_fails_closed_with_safe_diagnostics(self) -> None:
        """An unavailable control is inconclusive, never a successful control."""
        canary = _import_canary()
        error = type("NetworkError", (Exception,), {})(
            "secret-cookie=abc123 https://evil.example.com/token"
        )
        error.transport_error_kind = "proxy"
        native = _fake_native(
            solve_outcome=_cleared_outcome(),
            get_cleared_response=_ok_response(),
            control_exc=error,
        )
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=10,
        )
        assert result["status"] == "FAILED"
        assert result["category"] == "NetworkError"
        assert result["stage"] == "negative_control"
        assert result["negative_control"] == "INCONCLUSIVE"
        assert result["transport_error_kind"] == "proxy"
        serialized = json.dumps(result)
        assert "secret-cookie" not in serialized
        assert "abc123" not in serialized
        assert "evil.example.com" not in serialized

    def test_control_timeout_fails_closed(self) -> None:
        canary = _import_canary()
        native = _fake_native(
            solve_outcome=_cleared_outcome(),
            get_cleared_response=_ok_response(),
            control_exc=TimeoutError("secret-timeout-detail"),
        )
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=10,
        )
        assert result == {
            "status": "FAILED",
            "category": "negative_control_timeout",
            "stage": "negative_control",
            "negative_control": "INCONCLUSIVE",
        }

    def test_missing_control_api_fails_closed(self) -> None:
        """An older native module without a plain GET cannot produce CLEARED."""
        canary = _import_canary()

        class Options:
            def __init__(self, *, sink: object = None, raw_sink: bool = False) -> None:
                self.sink = sink

        class Browser:
            @classmethod
            def from_json(cls, *args: object) -> "Browser":
                return cls()

            def has_jsd_clean_frame(self) -> bool:
                return True

            async def solve(self, url: str, *, options: object) -> Any:
                options.sink.artifact("jsd-payload.json", b"discard")
                return _cleared_outcome()

            async def get_cleared(self, url: str, clearance: object) -> Any:
                return _ok_response()

        native = type("LegacyNative", (), {"Browser": Browser, "Options": Options})
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=10,
        )
        assert result == {
            "status": "FAILED",
            "category": "negative_control_unavailable",
            "stage": "negative_control",
            "negative_control": "INCONCLUSIVE",
        }

    @pytest.mark.parametrize(
        "cookies",
        [
            [],
            [type("Cookie", (), {"name": "cf_clearance", "value": ""})()],
            [type("Cookie", (), {"name": "cf_clearance", "value": "   "})()],
            [type("Cookie", (), {"name": "other", "value": "valid-clearance"})()],
        ],
    )
    def test_candidate_requires_nonempty_cf_clearance_cookie(self, cookies: list[Any]) -> None:
        """A clearance string alone must not hide a missing or empty cookie jar entry."""
        canary = _import_canary()
        outcome = _cleared_outcome()
        outcome.clearance.cookies = cookies
        native = _fake_native(
            solve_outcome=outcome,
            get_cleared_response=_ok_response(),
        )
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=10,
        )
        assert result["status"] == "FAILED"
        assert result["category"] == "clearance_empty"
        assert native.calls["candidate_gets"] == 0
        assert native.calls["control_gets"] == 0


class TestTransportCoverage:
    @pytest.mark.parametrize(
        "kind",
        ["dns", "connect", "tls", "timeout", "body", "decode", "certificate", "proxy", "other"],
    )
    def test_solve_transport_kind_is_sanitized_and_counted(self, kind: str) -> None:
        canary = _import_canary()
        error = type("NetworkError", (Exception,), {})("secret-cookie=abc123")
        error.transport_error_kind = kind
        native = _fake_native(solve_exc=error)
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=10,
        )
        assert result["category"] == "NetworkError"
        assert result["transport_error_kind"] == kind
        assert native.calls["candidate_solves"] == 1
        assert native.calls["candidate_gets"] == 0
        assert native.calls["control_gets"] == 0
        assert "secret-cookie" not in json.dumps(result)

    @pytest.mark.parametrize(
        "kind",
        ["dns", "connect", "tls", "timeout", "body", "decode", "certificate", "proxy", "other"],
    )
    def test_control_transport_kind_is_inconclusive_and_counted(self, kind: str) -> None:
        canary = _import_canary()
        error = type("NetworkError", (Exception,), {})("secret-cookie=abc123")
        error.transport_error_kind = kind
        native = _fake_native(
            solve_outcome=_cleared_outcome(),
            get_cleared_response=_ok_response(),
            control_exc=error,
        )
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=10,
        )
        assert result["negative_control"] == "INCONCLUSIVE"
        assert result["transport_error_kind"] == kind
        assert native.calls["candidate_solves"] == 1
        assert native.calls["candidate_gets"] == 1
        assert native.calls["control_gets"] == 1
        assert native.calls["control_solves"] == 0
        assert "secret-cookie" not in json.dumps(result)


# ── install_shapes in failure output ────────────────────────────────────────


class TestInstallShapesInFailure:
    def test_shapes_present_in_construction_failure(self) -> None:
        canary = _import_canary()
        shapes = _shapes_text(instructions_total=150, unresolved_keys=4)
        native = _fake_native(
            from_json_exc=RuntimeError(f"key not found install_shapes={shapes}"),
        )
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=10,
        )
        assert result["status"] == "FAILED"
        assert result["install_shapes"]["instructions_total"] == 150
        assert result["install_shapes"]["unresolved_keys"] == 4

    def test_shapes_contain_no_names_or_secrets(self) -> None:
        canary = _import_canary()
        shapes = _shapes_text(instructions_total=100)
        native = _fake_native(
            from_json_exc=RuntimeError(
                f"target=secret_name install_shapes={shapes}"
            ),
        )
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=10,
        )
        serialized = json.dumps(result)
        assert "secret_name" not in serialized

    def test_fnv1a64_in_failure_output(self) -> None:
        """program_fnv1a64 appears in failure install_shapes."""
        canary = _import_canary()
        shapes = _shapes_text(program_fnv1a64=10928701020887953934)
        native = _fake_native(
            from_json_exc=RuntimeError(f"key not found install_shapes={shapes}"),
        )
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=10,
        )
        assert result["status"] == "FAILED"
        assert result["install_shapes"]["program_fnv1a64"] == 10928701020887953934


# ── Bounded fixed-shape diagnostics for target rejection ─────────────────────


class TestBoundedDiagnostics:
    """Verify target_rejection and factory_source_count in failure output."""

    def test_target_rejection_unknown_callee(self) -> None:
        canary = _import_canary()
        native = _fake_native(
            from_json_exc=RuntimeError(
                "key-transform factory for someTarget failed: "
                "UnresolvedCallee: the factory callee is not a known function"
            ),
        )
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=10,
        )
        assert result["status"] == "FAILED"
        assert result["target_rejection"] == "unknown_callee"

    def test_target_rejection_probe_mismatch(self) -> None:
        canary = _import_canary()
        native = _fake_native(
            from_json_exc=RuntimeError(
                "key-transform factory for someTarget failed: "
                "ProbeMismatch: the transform does not XOR with a fixed secret"
            ),
        )
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=10,
        )
        assert result["status"] == "FAILED"
        assert result["target_rejection"] == "probe_mismatch"

    def test_target_rejection_budget_exceeded(self) -> None:
        canary = _import_canary()
        native = _fake_native(
            from_json_exc=RuntimeError(
                "key-transform factory for someTarget failed: "
                "BudgetExceeded: too many steps"
            ),
        )
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=10,
        )
        assert result["status"] == "FAILED"
        assert result["target_rejection"] == "budget_exceeded"

    def test_target_rejection_unsupported_dynamic_code(self) -> None:
        canary = _import_canary()
        native = _fake_native(
            from_json_exc=RuntimeError(
                "key-transform factory for someTarget failed: "
                "UnsupportedDynamicCode: eval used"
            ),
        )
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=10,
        )
        assert result["status"] == "FAILED"
        assert result["target_rejection"] == "unsupported_dynamic_code"

    def test_target_rejection_ambiguous(self) -> None:
        canary = _import_canary()
        native = _fake_native(
            from_json_exc=RuntimeError("ambiguous key-transform factory for someTarget"),
        )
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=10,
        )
        assert result["status"] == "FAILED"
        assert result["target_rejection"] == "ambiguous"

    def test_factory_source_count_emitted(self) -> None:
        canary = _import_canary()
        native = _fake_native(
            from_json_exc=RuntimeError(
                "key-transform factory for target failed: "
                "UnresolvedCallee: no factory source found [factory_sources:0]"
            ),
        )
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=10,
        )
        assert result["status"] == "FAILED"
        assert result["factory_source_count"] == 0

    def test_no_raw_error_text_in_diagnostics(self) -> None:
        """Raw error text, URLs, names, cookies, tokens must never appear."""
        canary = _import_canary()
        native = _fake_native(
            from_json_exc=RuntimeError(
                "secret-cookie=abc123 https://evil.example.com/token "
                "key-transform factory for secretName failed: UnresolvedCallee: x"
            ),
        )
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=10,
        )
        serialized = json.dumps(result)
        assert "secret-cookie" not in serialized
        assert "abc123" not in serialized
        assert "evil.example.com" not in serialized
        assert "secretName" not in serialized

    def test_constructor_pc_stage(self) -> None:
        """constructor_pc missing must be categorized correctly."""
        canary = _import_canary()
        native = _fake_native(
            from_json_exc=RuntimeError("the VM constructor sets no program counter register"),
        )
        result = canary.run_canary(
            _native=native, _profile_loader=_loader, timeout=10,
        )
        assert result["status"] == "FAILED"
        assert result["stage"] == "constructor_pc"


# ── CLI --execute with dependency injection ──────────────────────────────────


def _offline_documents() -> dict[str, dict[str, Any]]:
    sha = "a" * 40
    digest = "b" * 64

    def document(**fields: Any) -> dict[str, Any]:
        identity = {
            "route": "/resources/js-protected",
            "head_sha": sha,
            "source_sha": sha,
            "source_sha256": "3" * 64,
            "program_sha256": "4" * 64,
            "capture_sha256": "5" * 64,
            "oracle_sha256": "6" * 64,
            "native_build_sha256": "2" * 64,
            "native_runner_sha256": "2" * 64,
            "full_ci_run_id": 51235736514,
            "full_ci_sha": sha,
            "profile_sha256": digest,
            "wheel_sha256": "1" * 64,
        }
        return {**identity, "status": "PASS", **fields}

    def oracle_step(
        seq: int,
        entry: tuple[int, int],
        decoder: tuple[int, int],
        opcode: int,
        next_state: tuple[int | None, int],
    ) -> dict[str, Any]:
        return {
            "seq": seq,
            "entry": {"pc": entry[0], "inputKey": entry[1]},
            "decoderPost": {"pc": decoder[0], "inputKey": decoder[1]},
            "opcode": opcode,
            "next": {"pc": next_state[0], "inputKey": next_state[1]},
            "captured": True,
        }

    oracle_steps = [
        oracle_step(0, (0, 211), (1, 2), 182, (5, 2)),
        oracle_step(1, (5, 2), (6, 95), 182, (10, 95)),
        oracle_step(2, (10, 95), (11, 230), 182, (15, 230)),
        oracle_step(3, (15, 230), (16, 203), 182, (20, 203)),
        oracle_step(4, (20, 203), (21, 106), 182, (25, 106)),
        oracle_step(5, (25, 106), (26, 23), 182, (30, 23)),
        oracle_step(6, (30, 23), (31, 142), 182, (35, 142)),
        oracle_step(7, (35, 142), (36, 67), 182, (40, 67)),
        oracle_step(8, (40, 67), (41, 82), 182, (45, 82)),
        oracle_step(9, (45, 82), (46, 79), 182, (50, 79)),
        oracle_step(10, (50, 79), (56, 255), 151, (125, 255)),
        oracle_step(11, (125, 255), (126, 238), 238, (128, 238)),
        oracle_step(12, (128, 238), (37661, 211), 182, (None, 211)),
    ]
    states = [
        {
            "pc": step["entry"]["pc"],
            "input_key": step["entry"]["inputKey"],
            "decoder_pc": step["decoderPost"]["pc"],
            "decoder_input_key": step["decoderPost"]["inputKey"],
            "opcode": step["opcode"],
            "normal_next_pc": step["next"]["pc"],
            "normal_next_input_key": step["next"]["inputKey"],
            "continuation": "Return" if step["next"]["pc"] is None else "Next",
        }
        for step in oracle_steps
    ]
    entries = [
        {
            "seq": seq,
            "captured": captured,
            "native": dict(captured),
            "next_total": 1,
            "next_truncated": False,
            "outcome": "proof",
        }
        for seq, captured in enumerate(states)
    ]
    probe_names = (
        "zero", "ramp", "alternate", "repeated_zero",
        "independent_zero", "independent_alternate",
    )
    probes = [
        {
            "name": name,
            "input_bytes": 32,
            "output_bytes": 32,
            "output_sha256": digest,
            "xor_consistent": True,
            "deterministic": True,
            "independent_instance": name.startswith("independent_"),
        }
        for name in probe_names
    ]
    codec_names = (
        "json", "deflate", "framing", "padding", "key",
        "rsa", "encrypted_frame", "base64", "raw_envelope",
    )
    vectors = [
        {"name": name, "native_sha256": digest, "independent_sha256": digest}
        for name in codec_names
    ]
    def case(
        name: str,
        status: str,
        stage: str,
        exit_code: int = 1,
        *,
        candidate_solves: int = 1,
        candidate_gets: int = 0,
        control_gets: int = 0,
        control_solves: int = 0,
        transport_kind: str = "none",
        negative_control: str = "NOT_RUN",
    ) -> dict[str, Any]:
        return {
            "name": name,
            "status": status,
            "stage": stage,
            "exit_code": exit_code,
            "candidate_solves": candidate_solves,
            "candidate_gets": candidate_gets,
            "control_gets": control_gets,
            "control_solves": control_solves,
            "transport_kind": transport_kind,
            "negative_control": negative_control,
            "sanitized": True,
        }

    cases = [
        case("missing_challenge", "NO_CURRENT_CHALLENGE", "fresh_challenge"),
        case("missing_freshness", "NO_CURRENT_CLEARANCE", "fresh_clearance"),
        case("wrong_event", "NO_CURRENT_CHALLENGE", "fresh_challenge"),
        case("stale_cookie", "NO_CURRENT_CHALLENGE", "fresh_challenge"),
        case("blank_cookie", "FAILED", "clearance_empty"),
        case("wrong_cookie", "FAILED", "clearance_empty"),
        case("non_2xx", "FAILED", "get_cleared", candidate_gets=1),
        case("redirect", "FAILED", "get_cleared", candidate_gets=1),
        case("cross_origin", "FAILED", "get_cleared", candidate_gets=1),
        case("empty_body", "FAILED", "get_cleared", candidate_gets=1),
        case("challenge_markers", "FAILED", "get_cleared", candidate_gets=1),
        case("accepted_control", "FAILED", "negative_control", candidate_gets=1, control_gets=1, negative_control="FAIL"),
        case("error_control", "FAILED", "negative_control", candidate_gets=1, control_gets=1, transport_kind="connect", negative_control="INCONCLUSIVE"),
        case("timeout_control", "FAILED", "negative_control_timeout", candidate_gets=1, control_gets=1, negative_control="INCONCLUSIVE"),
        case("absent_negative_control", "FAILED", "negative_control_unavailable", candidate_gets=1, negative_control="INCONCLUSIVE"),
        case("wrong_wire", "FAILED", "06-first-post-loopback", 2, candidate_solves=0),
        case("secret_diagnostics", "FAILED", "unclassified"),
        case("success", "CLEARED", "accepted", 0, candidate_gets=1, control_gets=1, negative_control="PASS"),
    ]
    for boundary, stage in (
        ("solve", "unclassified"), ("get", "get_cleared"), ("control", "negative_control"),
    ):
        for kind in ("dns", "connect", "tls", "timeout", "body", "decode", "certificate", "proxy", "other"):
            cases.append(case(
                f"{boundary}_transport_{kind}",
                "FAILED",
                stage,
                candidate_gets=int(boundary != "solve"),
                control_gets=int(boundary == "control"),
                transport_kind=kind,
                negative_control="INCONCLUSIVE" if boundary == "control" else "NOT_RUN",
            ))
    return {
        "00-final-evidence-manifest.json": document(
            clean_tree=True,
            reviewed=True,
            full_ci_conclusion="success",
            prefix_steps=13,
            program_bytes=4096,
            program_fnv1a64=123456789,
        ),
        "01-captured-prefix.json": document(
            prefix_status="full_match",
            differential_verdict="MATCH",
            matched=13,
            total=13,
            fallback=False,
            continuous=False,
            unfollowed=0,
            throwing=0,
            failures=0,
            static_fallbacks=0,
            entries=entries,
            oracle_steps=oracle_steps,
        ),
        "02-captured-listing.json": document(
            full_listing_ready=True,
            failures_total=0,
            past_end=0,
            undecoded=0,
            no_handler=0,
            faults=0,
            too_many_paths=0,
            depth_limited=0,
            unfollowed=0,
            throwing=0,
            static_find_calls=0,
            static_machine_calls=0,
            static_entry_retries=0,
            root_pc=0,
            root_input_key=211,
            root_opcode=182,
            initialization_instructions=13,
            instructions_total=14,
        ),
        "03-captured-installation.json": document(
            built_target=True,
            prepared_session=True,
            factory_binding_count=1,
            factory_source_sha256="b" * 64,
            call_result_sha256="c" * 64,
            target_sink_sha256="d" * 64,
            probe_contract=probes,
            same_instance_deterministic=True,
            independent_instance_deterministic=True,
            zero_probe_halves_equal=True,
            secret_bytes=16,
            bounded_factory_execution=True,
            static_fallbacks=0,
            program_bytes=4096,
            program_fnv1a64=123456789,
        ),
        "04-payload-codec.json": document(
            ordered_field_count=4,
            ordered_fields_sha256="a" * 64,
            oracle_ordered_fields_sha256="a" * 64,
            evaluated_values_sha256="b" * 64,
            oracle_evaluated_values_sha256="b" * 64,
            write_order_sha256="c" * 64,
            oracle_write_order_sha256="c" * 64,
            codec_vectors=vectors,
            fresh_seed=True,
            send_anchor_bound=True,
            origin="Page",
            stage="Orchestrator",
            wire="Raw",
            raw_envelope_sha256="7" * 64,
        ),
        "05-safari-clean-frame.json": document(
            inline=True,
            headless_provenance=True,
            schema_valid=True,
            profile_digest=digest,
            capture_mode="headless",
            window_root=True,
            navigator_root=True,
            document_root=True,
            cookie_placeholder=True,
            path_to_typed_values=True,
        ),
        "05-safari-profile-preflight.json": document(
            has_jsd_clean_frame=True,
            packaged_profile_digest_matches=True,
            native_only=True,
            profile_digest=digest,
            native_build_sha256="2" * 64,
            native_runner_sha256="2" * 64,
            wheel_sha256="1" * 64,
        ),
        "06-first-post-loopback.json": document(
            request_count=1,
            retry_count=0,
            origin="Page",
            stage="Orchestrator",
            wire="Raw",
            content_type="application/octet-stream",
            response_status=200,
            content_length=1024,
            body_bytes=1024,
            body_sha256="7" * 64,
            expected_body_sha256="7" * 64,
            response_program_sha256="9" * 64,
            expected_response_program_sha256="9" * 64,
            origin_header="same-origin",
            referer_header="page",
            cf_chl_header="present-redacted",
            header_order="orchestrator_raw_post",
        ),
        "07-acceptance-offline.json": document(
            stale_cookie_rejected=True,
            missing_freshness_rejected=True,
            wrong_wire_encoding_rejected=True,
            absent_negative_control_rejected=True,
            all_predicates=True,
            failed_tests=0,
            tests_passed=166,
            cases=cases,
        ),
    }


def _write_offline_bundle(
    directory: Path, documents: dict[str, dict[str, Any]],
) -> None:
    for name, value in documents.items():
        (directory / name).write_text(json.dumps(value), encoding="utf-8")


def _offline_validator(canary: Any) -> Any:
    validator = getattr(canary, "validate_offline_evidence", None)
    assert callable(validator)
    return validator


def _runtime_document() -> dict[str, Any]:
    return {
        "head_sha": "a" * 40,
        "clean_tree": True,
        "native_build_sha256": "2" * 64,
        "native_runner_sha256": "2" * 64,
        "native_wheel_sha256": "1" * 64,
        "profile_sha256": "b" * 64,
    }


class TestOfflineEvidencePreflight:
    def test_complete_bundle_passes_with_bounded_summary(self, tmp_path: Path) -> None:
        canary = _import_canary()
        _write_offline_bundle(tmp_path, _offline_documents())
        result = _offline_validator(canary)(tmp_path)
        assert result == {
            "status": "PASS",
            "source_sha": "a" * 40,
            "artifacts_total": 9,
        }

    def test_bundle_must_match_the_executed_source_sha(self, tmp_path: Path) -> None:
        canary = _import_canary()
        _write_offline_bundle(tmp_path, _offline_documents())
        validator = _offline_validator(canary)
        assert "expected_source_sha" in inspect.signature(validator).parameters
        result = validator(tmp_path, expected_source_sha="c" * 40)
        assert result["status"] == "FAILED"
        assert result["stage"] == "source_identity"

    def test_runtime_binds_checkout_cleanliness_native_wheel_and_profile(
        self, tmp_path: Path,
    ) -> None:
        canary = _import_canary()
        _write_offline_bundle(tmp_path, _offline_documents())
        validator = _offline_validator(canary)
        assert "runtime" in inspect.signature(validator).parameters
        assert validator(tmp_path, runtime=_runtime_document())["status"] == "PASS"

        for field, value, stage in (
            ("head_sha", "c" * 40, "source_identity"),
            ("clean_tree", False, "source_identity"),
            ("native_build_sha256", "9" * 64, "native_identity"),
            ("native_runner_sha256", "9" * 64, "native_identity"),
            ("native_wheel_sha256", "9" * 64, "native_identity"),
            ("profile_sha256", "9" * 64, "native_identity"),
        ):
            runtime = _runtime_document()
            runtime[field] = value
            result = validator(tmp_path, runtime=runtime)
            assert result["status"] == "FAILED"
            assert result["stage"] == stage

    def test_wheel_runtime_identity_compares_installed_and_packaged_bytes(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
    ) -> None:
        canary = _import_canary()
        collector = getattr(canary, "_collect_runtime_identity", None)
        assert callable(collector)
        package = tmp_path / "site" / "cfsolve_auto_native"
        package.mkdir(parents=True)
        profile = b'{"profile":"reviewed"}'
        binary = b"native-binary"
        (package / "__init__.py").write_bytes(b"")
        (package / "_native.pyd").write_bytes(binary)
        (package / "profiles").mkdir()
        (package / "profiles" / "safari-26-ios.json").write_bytes(profile)
        wheel = tmp_path / "native.whl"
        with zipfile.ZipFile(wheel, "w") as archive:
            archive.writestr("cfsolve_auto_native/_native.pyd", binary)
            archive.writestr("cfsolve_auto_native/profiles/safari-26-ios.json", profile)
        native = type("Native", (), {"__file__": str(package / "__init__.py")})
        monkeypatch.setitem(
            sys.modules,
            "cfsolve_auto_native._native",
            type("Extension", (), {"__file__": str(package / "_native.pyd")}),
        )
        monkeypatch.setattr(
            canary,
            "_checkout_identity",
            lambda: {"head_sha": "a" * 40, "clean_tree": True},
        )
        runtime = collector(native, wheel)
        assert runtime == {
            "head_sha": "a" * 40,
            "clean_tree": True,
            "native_build_sha256": hashlib.sha256(binary).hexdigest(),
            "native_runner_sha256": hashlib.sha256(binary).hexdigest(),
            "native_wheel_sha256": hashlib.sha256(wheel.read_bytes()).hexdigest(),
            "profile_sha256": hashlib.sha256(profile).hexdigest(),
        }

        (package / "profiles" / "safari-26-ios.json").write_bytes(b"{}")
        with pytest.raises(ValueError, match="profile"):
            collector(native, wheel)

    @pytest.mark.parametrize(
        ("name", "expected_stage"),
        [
            ("04-payload-codec.json", "04-payload-codec"),
            ("06-first-post-loopback.json", "06-first-post-loopback"),
        ],
    )
    def test_wrong_wire_encoding_is_rejected(
        self, name: str, expected_stage: str, tmp_path: Path,
    ) -> None:
        canary = _import_canary()
        documents = _offline_documents()
        documents[name]["wire"] = "Base64"
        _write_offline_bundle(tmp_path, documents)
        result = _offline_validator(canary)(tmp_path)
        assert result["status"] == "FAILED"
        assert result["stage"] == expected_stage

    @pytest.mark.parametrize(
        "predicate",
        [
            "stale_cookie_rejected",
            "missing_freshness_rejected",
            "wrong_wire_encoding_rejected",
            "absent_negative_control_rejected",
            "all_predicates",
        ],
    )
    def test_unified_offline_acceptance_predicates_are_required(
        self, predicate: str, tmp_path: Path,
    ) -> None:
        canary = _import_canary()
        documents = _offline_documents()
        documents["07-acceptance-offline.json"][predicate] = False
        _write_offline_bundle(tmp_path, documents)
        result = _offline_validator(canary)(tmp_path)
        assert result["status"] == "FAILED"
        assert result["stage"] == "07-acceptance-offline"

    def test_missing_artifact_and_source_identity_mismatch_fail_closed(
        self, tmp_path: Path,
    ) -> None:
        canary = _import_canary()
        documents = _offline_documents()
        del documents["03-captured-installation.json"]
        _write_offline_bundle(tmp_path, documents)
        result = _offline_validator(canary)(tmp_path)
        assert result["status"] == "FAILED"
        assert result["stage"] == "03-captured-installation"

        (tmp_path / "03-captured-installation.json").write_text(
            json.dumps(_offline_documents()["03-captured-installation.json"]),
            encoding="utf-8",
        )
        prefix = json.loads((tmp_path / "01-captured-prefix.json").read_text())
        prefix["source_sha"] = "c" * 40
        (tmp_path / "01-captured-prefix.json").write_text(json.dumps(prefix))
        result = _offline_validator(canary)(tmp_path)
        assert result["status"] == "FAILED"
        assert result["stage"] == "source_identity"

    def test_loopback_requires_exact_length_body_and_response_decode(
        self, tmp_path: Path,
    ) -> None:
        canary = _import_canary()
        for field in (
            "content_length", "body_sha256", "response_program_sha256",
        ):
            documents = _offline_documents()
            documents["06-first-post-loopback.json"][field] = (
                999 if field == "content_length" else "a" * 64
            )
            _write_offline_bundle(tmp_path, documents)
            result = _offline_validator(canary)(tmp_path)
            assert result["status"] == "FAILED"
            assert result["stage"] == "06-first-post-loopback"

    @pytest.mark.parametrize(
        ("name", "field"),
        [
            ("02-captured-listing.json", "failures_total"),
            ("06-first-post-loopback.json", "retry_count"),
        ],
    )
    def test_boolean_is_not_a_numeric_evidence_value(
        self, name: str, field: str, tmp_path: Path,
    ) -> None:
        canary = _import_canary()
        documents = _offline_documents()
        documents[name][field] = False
        _write_offline_bundle(tmp_path, documents)
        result = _offline_validator(canary)(tmp_path)
        assert result["status"] == "FAILED"
        assert result["stage"] == name.removesuffix(".json")

    def test_manifest_declares_the_exact_full_chain_size(self, tmp_path: Path) -> None:
        canary = _import_canary()
        documents = _offline_documents()
        documents["00-final-evidence-manifest.json"]["prefix_steps"] = 1
        _write_offline_bundle(tmp_path, documents)
        result = _offline_validator(canary)(tmp_path)
        assert result["status"] == "FAILED"
        assert result["stage"] == "01-captured-prefix"

        documents = _offline_documents()
        documents["01-captured-prefix.json"]["entries"].pop()
        _write_offline_bundle(tmp_path, documents)
        result = _offline_validator(canary)(tmp_path)
        assert result["status"] == "FAILED"
        assert result["stage"] == "01-captured-prefix"

    @pytest.mark.parametrize(
        ("side", "field"),
        [
            ("native", "pc"),
            ("native", "input_key"),
            ("native", "opcode"),
            ("native", "normal_next_pc"),
            ("native", "normal_next_input_key"),
            ("native", "continuation"),
            ("captured", "normal_next_pc"),
        ],
    )
    def test_every_prefix_entry_and_continuation_comparison_is_literal(
        self, side: str, field: str, tmp_path: Path,
    ) -> None:
        canary = _import_canary()
        documents = _offline_documents()
        entry = documents["01-captured-prefix.json"]["entries"][0]
        entry[side][field] = (
            "Throw" if field == "continuation" else 999
        )
        _write_offline_bundle(tmp_path, documents)
        result = _offline_validator(canary)(tmp_path)
        assert result["status"] == "FAILED"
        assert result["stage"] == "01-captured-prefix"

    @pytest.mark.parametrize(
        ("name", "field"),
        [
            ("01-captured-prefix.json", "unfollowed"),
            ("01-captured-prefix.json", "throwing"),
            ("01-captured-prefix.json", "failures"),
            ("01-captured-prefix.json", "static_fallbacks"),
            ("02-captured-listing.json", "static_find_calls"),
            ("02-captured-listing.json", "static_machine_calls"),
            ("02-captured-listing.json", "static_entry_retries"),
            ("03-captured-installation.json", "static_fallbacks"),
        ],
    )
    def test_failures_throws_and_static_fallbacks_are_zero(
        self, name: str, field: str, tmp_path: Path,
    ) -> None:
        canary = _import_canary()
        documents = _offline_documents()
        documents[name][field] = 1
        _write_offline_bundle(tmp_path, documents)
        result = _offline_validator(canary)(tmp_path)
        assert result["status"] == "FAILED"
        assert result["stage"] == name.removesuffix(".json")

    def test_manifest_requires_ci_and_all_native_oracle_identities(
        self, tmp_path: Path,
    ) -> None:
        canary = _import_canary()
        for field in (
            "full_ci_run_id",
            "native_build_sha256",
            "native_runner_sha256",
            "source_sha256",
            "program_sha256",
            "capture_sha256",
            "oracle_sha256",
        ):
            documents = _offline_documents()
            del documents["00-final-evidence-manifest.json"][field]
            _write_offline_bundle(tmp_path, documents)
            result = _offline_validator(canary)(tmp_path)
            assert result["status"] == "FAILED"
            assert result["stage"] == "00-final-evidence-manifest"

    def test_factory_probe_contract_is_complete_and_bounded(self, tmp_path: Path) -> None:
        canary = _import_canary()
        documents = _offline_documents()
        documents["03-captured-installation.json"]["probe_contract"].pop()
        _write_offline_bundle(tmp_path, documents)
        result = _offline_validator(canary)(tmp_path)
        assert result["status"] == "FAILED"
        assert result["stage"] == "03-captured-installation"

        documents = _offline_documents()
        documents["03-captured-installation.json"]["probe_contract"][1]["input_bytes"] = 16
        documents["03-captured-installation.json"]["secret_bytes"] = 32
        _write_offline_bundle(tmp_path, documents)
        result = _offline_validator(canary)(tmp_path)
        assert result["status"] == "FAILED"
        assert result["stage"] == "03-captured-installation"

    def test_payload_loopback_digests_and_headers_must_cross_match(
        self, tmp_path: Path,
    ) -> None:
        canary = _import_canary()
        documents = _offline_documents()
        documents["04-payload-codec.json"]["raw_envelope_sha256"] = "a" * 64
        _write_offline_bundle(tmp_path, documents)
        result = _offline_validator(canary)(tmp_path)
        assert result["status"] == "FAILED"
        assert result["stage"] == "06-first-post-loopback"

        for field in (
            "origin_header", "referer_header", "cf_chl_header", "header_order",
        ):
            documents = _offline_documents()
            documents["06-first-post-loopback.json"][field] = "unexpected"
            _write_offline_bundle(tmp_path, documents)
            result = _offline_validator(canary)(tmp_path)
            assert result["status"] == "FAILED"
            assert result["stage"] == "06-first-post-loopback"

    def test_codec_vector_and_listing_root_use_independent_values(
        self, tmp_path: Path,
    ) -> None:
        canary = _import_canary()
        documents = _offline_documents()
        documents["04-payload-codec.json"]["codec_vectors"][0]["independent_sha256"] = "a" * 64
        _write_offline_bundle(tmp_path, documents)
        result = _offline_validator(canary)(tmp_path)
        assert result["status"] == "FAILED"
        assert result["stage"] == "04-payload-codec"

        documents = _offline_documents()
        documents["02-captured-listing.json"]["root_opcode"] = 999
        _write_offline_bundle(tmp_path, documents)
        result = _offline_validator(canary)(tmp_path)
        assert result["status"] == "FAILED"
        assert result["stage"] == "02-captured-listing"

    def test_extra_keys_and_recursive_secret_content_are_rejected(
        self, tmp_path: Path,
    ) -> None:
        canary = _import_canary()
        documents = _offline_documents()
        documents["07-acceptance-offline.json"]["unexpected"] = "harmless"
        _write_offline_bundle(tmp_path, documents)
        result = _offline_validator(canary)(tmp_path)
        assert result["status"] == "FAILED"
        assert result["stage"] == "07-acceptance-offline"

        documents = _offline_documents()
        entry = documents["01-captured-prefix.json"]["entries"][0]
        entry["captured"]["raw_cookie"] = "cf_clearance=secret"
        _write_offline_bundle(tmp_path, documents)
        result = _offline_validator(canary)(tmp_path)
        assert result["status"] == "FAILED"
        assert result["stage"] == "01-captured-prefix"

        documents = _offline_documents()
        documents["07-acceptance-offline.json"]["cases"][0]["status"] = (
            "FAILED cf_clearance=secret"
        )
        _write_offline_bundle(tmp_path, documents)
        result = _offline_validator(canary)(tmp_path)
        assert result["status"] == "FAILED"
        assert result["stage"] == "07-acceptance-offline"

    def test_duplicate_json_keys_are_ambiguous_and_rejected(
        self, tmp_path: Path,
    ) -> None:
        canary = _import_canary()
        documents = _offline_documents()
        _write_offline_bundle(tmp_path, documents)
        target = tmp_path / "01-captured-prefix.json"
        text = target.read_text(encoding="utf-8")
        target.write_text(text.replace('"matched": 13', '"matched": 13, "matched": 13'))
        result = _offline_validator(canary)(tmp_path)
        assert result["status"] == "FAILED"
        assert result["stage"] == "01-captured-prefix"

    def test_one_entry_terminal_cannot_replace_the_independent_oracle_chain(
        self, tmp_path: Path,
    ) -> None:
        canary = _import_canary()
        documents = _offline_documents()
        manifest = documents["00-final-evidence-manifest.json"]
        prefix = documents["01-captured-prefix.json"]
        manifest["prefix_steps"] = 1
        prefix["matched"] = prefix["total"] = 1
        prefix["entries"] = prefix["entries"][-1:]
        prefix["oracle_steps"] = prefix["oracle_steps"][-1:]
        prefix["entries"][0]["seq"] = prefix["oracle_steps"][0]["seq"] = 0
        root = prefix["entries"][0]["captured"]
        listing = documents["02-captured-listing.json"]
        listing["root_pc"] = root["pc"]
        listing["root_input_key"] = root["input_key"]
        listing["root_opcode"] = root["opcode"]
        listing["initialization_instructions"] = 1
        _write_offline_bundle(tmp_path, documents)
        result = _offline_validator(canary)(tmp_path)
        assert result["status"] == "FAILED"
        assert result["stage"] == "01-captured-prefix"

    def test_listing_total_is_not_limited_to_13_main_prefix_steps(
        self, tmp_path: Path,
    ) -> None:
        """Auxiliary closure instructions are additional to the 13 captured prefix steps."""
        canary = _import_canary()
        documents = _offline_documents()
        listing = documents["02-captured-listing.json"]
        assert listing["instructions_total"] == 14
        assert listing["initialization_instructions"] == 13
        _write_offline_bundle(tmp_path, documents)
        assert _offline_validator(canary)(tmp_path)["status"] == "PASS"

    @pytest.mark.parametrize("instructions_total", (12, 13))
    def test_listing_total_must_cover_initialization_and_auxiliary_closures(
        self, tmp_path: Path, instructions_total: int,
    ) -> None:
        """Dropping auxiliary closure coverage or initialization must fail closed."""
        canary = _import_canary()
        documents = _offline_documents()
        documents["02-captured-listing.json"]["instructions_total"] = instructions_total
        _write_offline_bundle(tmp_path, documents)
        result = _offline_validator(canary)(tmp_path)
        assert result["status"] == "FAILED"
        assert result["stage"] == "02-captured-listing"

    @pytest.mark.parametrize(
        ("name", "field"),
        [
            ("01-captured-prefix.json", "route"),
            ("02-captured-listing.json", "oracle_sha256"),
            ("03-captured-installation.json", "native_runner_sha256"),
            ("04-payload-codec.json", "full_ci_run_id"),
            ("05-safari-clean-frame.json", "profile_sha256"),
            ("06-first-post-loopback.json", "wheel_sha256"),
            ("07-acceptance-offline.json", "head_sha"),
        ],
    )
    def test_each_artifact_rechecks_manifest_identity(
        self, name: str, field: str, tmp_path: Path,
    ) -> None:
        canary = _import_canary()
        documents = _offline_documents()
        documents[name][field] = (
            "c" * 40 if field == "head_sha" else "9" * 64
        ) if field != "route" and field != "full_ci_run_id" else (
            "/resources/public" if field == "route" else 1
        )
        _write_offline_bundle(tmp_path, documents)
        result = _offline_validator(canary)(tmp_path)
        assert result["status"] == "FAILED"
        assert result["stage"] == name.removesuffix(".json")

    def test_g6_evidence_covers_every_response_control_and_transport_branch(
        self, tmp_path: Path,
    ) -> None:
        canary = _import_canary()
        documents = _offline_documents()
        cases = documents["07-acceptance-offline.json"]["cases"]
        names = {case["name"] for case in cases}
        required = {
            "missing_challenge", "missing_freshness", "wrong_event", "stale_cookie",
            "blank_cookie", "wrong_cookie", "non_2xx", "redirect", "cross_origin",
            "empty_body", "challenge_markers", "accepted_control", "error_control",
            "timeout_control", "absent_negative_control", "wrong_wire",
            "secret_diagnostics", "success",
        }
        for boundary in ("solve", "get", "control"):
            for kind in ("dns", "connect", "tls", "timeout", "body", "decode", "certificate", "proxy", "other"):
                required.add(f"{boundary}_transport_{kind}")
        assert names == required

        cases[:] = [case for case in cases if case["name"] != "control_transport_proxy"]
        _write_offline_bundle(tmp_path, documents)
        result = _offline_validator(canary)(tmp_path)
        assert result["status"] == "FAILED"
        assert result["stage"] == "07-acceptance-offline"


class TestCliExecute:
    def test_real_execute_uses_spawn_supervisor(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    ) -> None:
        canary = _import_canary()
        calls: list[tuple[list[str], float]] = []

        def supervise(argv: list[str], timeout: float) -> tuple[int, dict[str, Any]]:
            calls.append((argv, timeout))
            return 0, {"status": "CLEARED", "negative_control": "PASS"}

        monkeypatch.setattr(canary, "_run_spawned_attempt", supervise)
        rc = canary.main([
            "--execute",
            "--offline-evidence-dir", "evidence",
            "--source-sha", "a" * 40,
            "--native-wheel", "native.whl",
        ])
        assert rc == 0
        assert calls == [([
            "--execute",
            "--offline-evidence-dir", "evidence",
            "--source-sha", "a" * 40,
            "--native-wheel", "native.whl",
        ], 120)]
        assert json.loads(capsys.readouterr().out)["status"] == "CLEARED"

    def test_execute_cleared_returns_0(self, capsys: pytest.CaptureFixture[str]) -> None:
        canary = _import_canary()
        native = _fake_native(
            solve_outcome=_cleared_outcome(),
            get_cleared_response=_ok_response(),
        )
        rc = canary.main(
            ["--execute"], _native=native, _profile_loader=_loader,
            _offline_preflight=lambda _: {"status": "PASS"},
        )
        assert rc == 0
        out = json.loads(capsys.readouterr().out)
        assert out["status"] == "CLEARED"

    def test_execute_failure_returns_1(self, capsys: pytest.CaptureFixture[str]) -> None:
        canary = _import_canary()
        native = _fake_native(
            from_json_exc=RuntimeError("boom"),
        )
        rc = canary.main(
            ["--execute"], _native=native, _profile_loader=_loader,
            _offline_preflight=lambda _: {"status": "PASS"},
        )
        assert rc == 1
        out = json.loads(capsys.readouterr().out)
        assert out["status"] == "FAILED"

    def test_execute_custom_timeout_forwarded(self) -> None:
        """--timeout 60 must reach run_canary as timeout=60."""
        canary = _import_canary()
        captured: list[int] = []
        original_run = canary.run_canary

        def spy_run(**kwargs: Any) -> dict[str, Any]:
            captured.append(kwargs.get("timeout", 0))
            return {"status": "FAILED", "category": "test"}

        canary.run_canary = spy_run
        try:
            canary.main(
                ["--execute", "--timeout", "60"],
                _native=_fake_native(solve_outcome=_cleared_outcome()),
                _profile_loader=_loader,
                _offline_preflight=lambda _: {"status": "PASS"},
            )
        finally:
            canary.run_canary = original_run
        assert captured == [60]

    def test_wrong_wire_bundle_stops_before_native(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str],
    ) -> None:
        canary = _import_canary()
        documents = _offline_documents()
        documents["06-first-post-loopback.json"]["wire"] = "Base64"
        _write_offline_bundle(tmp_path, documents)
        native = _fake_native(
            solve_outcome=_cleared_outcome(),
            get_cleared_response=_ok_response(),
        )
        rc = canary.main(
            [
                "--execute",
                "--offline-evidence-dir", str(tmp_path),
                "--source-sha", "a" * 40,
            ],
            _native=native,
            _profile_loader=_loader,
            _runtime_identity=lambda *_: _runtime_document(),
        )
        assert rc == 2
        result = json.loads(capsys.readouterr().out)
        assert result["category"] == "offline_preflight_failed"
        assert result["stage"] == "06-first-post-loopback"
        assert native.calls["constructions"] == 0

    def test_source_mismatch_stops_before_native(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str],
    ) -> None:
        canary = _import_canary()
        _write_offline_bundle(tmp_path, _offline_documents())
        native = _fake_native(
            solve_outcome=_cleared_outcome(),
            get_cleared_response=_ok_response(),
        )
        rc = canary.main(
            [
                "--execute",
                "--offline-evidence-dir", str(tmp_path),
                "--source-sha", "c" * 40,
            ],
            _native=native,
            _profile_loader=_loader,
            _runtime_identity=lambda *_: _runtime_document(),
        )
        assert rc == 2
        result = json.loads(capsys.readouterr().out)
        assert result["stage"] == "source_identity"
        assert native.calls["constructions"] == 0

    def test_complete_bundle_and_acceptance_pass_through_real_validator(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str],
    ) -> None:
        canary = _import_canary()
        _write_offline_bundle(tmp_path, _offline_documents())
        native = _fake_native(
            solve_outcome=_cleared_outcome(),
            get_cleared_response=_ok_response(),
        )
        rc = canary.main(
            [
                "--execute",
                "--offline-evidence-dir", str(tmp_path),
                "--source-sha", "a" * 40,
            ],
            _native=native,
            _profile_loader=_loader,
            _runtime_identity=lambda *_: _runtime_document(),
        )
        assert rc == 0
        assert json.loads(capsys.readouterr().out)["status"] == "CLEARED"

    def test_dirty_executing_checkout_stops_before_browser(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str],
    ) -> None:
        canary = _import_canary()
        assert "_runtime_identity" in inspect.signature(canary.main).parameters
        _write_offline_bundle(tmp_path, _offline_documents())
        native = _fake_native(
            solve_outcome=_cleared_outcome(),
            get_cleared_response=_ok_response(),
        )
        runtime = _runtime_document()
        runtime["clean_tree"] = False
        rc = canary.main(
            [
                "--execute",
                "--offline-evidence-dir", str(tmp_path),
                "--source-sha", "a" * 40,
            ],
            _native=native,
            _profile_loader=_loader,
            _runtime_identity=lambda *_: runtime,
        )
        assert rc == 2
        result = json.loads(capsys.readouterr().out)
        assert result["stage"] == "source_identity"
        assert native.calls["constructions"] == 0


# ── Workflow file gates ─────────────────────────────────────────────────────


WORKFLOW_PATH = (
    Path(__file__).resolve().parents[2]
    / ".github" / "workflows" / "buytea-native-canary.yml"
)
CHECKOUT_SHA = "11bd71901bbe5b1630ceea73d27597364c9af683"
SETUP_UV_SHA = "d4b2f3b6ecc6e67c4457f6d3e41ec42d3d0fcb86"


def _wf() -> str:
    if not WORKFLOW_PATH.exists():
        pytest.skip("Workflow not yet created")
    return WORKFLOW_PATH.read_text(encoding="utf-8")


class TestWorkflow:
    def test_manual_gate_and_read_only(self) -> None:
        text = _wf()
        assert "workflow_dispatch:" in text
        for t in ("push:", "pull_request:", "schedule:"):
            assert t not in text
        block = text.split("execute_authorized_canary:", 1)[1].split("permissions:", 1)[0]
        assert "required: true" in block
        assert "default: false" in block
        assert "type: boolean" in block
        assert "contents: read" in text
        assert "contents: write" not in text

    def test_offline_gate_and_live_dependency(self) -> None:
        text = _wf()
        assert "needs:" in text
        assert "execute_authorized_canary == true" in text

    def test_no_artifacts_no_browser_no_secrets(self) -> None:
        text = _wf()
        assert "upload-artifact" not in text
        assert "download-artifact" not in text
        assert "playwright" not in text.lower()
        assert "${{ secrets." not in text
        assert "git push" not in text

    def test_actions_pinned_to_sha(self) -> None:
        text = _wf()
        uses = re.findall(r"uses:\s*([^\s@]+)@([^\s#]+)", text)
        assert len(uses) > 0
        for action, rev in uses:
            assert re.fullmatch(r"[0-9a-f]{40}", rev), f"{action}@{rev}"
        assert f"actions/checkout@{CHECKOUT_SHA}" in text
        assert f"astral-sh/setup-uv@{SETUP_UV_SHA}" in text

    def test_ubuntu_locked_build_and_stderr_suppressed(self) -> None:
        text = _wf()
        assert "ubuntu-latest" in text
        assert "windows-latest" not in text
        assert "--locked" in text
        assert "maturin" in text.lower()
        assert "2>/dev/null" in text
