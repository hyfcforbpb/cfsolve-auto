"""Pure-offline contracts for the fixed-target native BuyTea canary.

No local browser, network, or native extension is used.  Tests import the
module lazily so collection does not break unrelated tests when the module
does not yet exist.  Dependency injection via ``_native`` and
``_profile_loader`` avoids any ``sys.modules`` pollution.
"""

from __future__ import annotations

import importlib
import inspect
import json
from pathlib import Path
import re
import sys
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
            if solve_exc is not None:
                raise solve_exc
            if options.sink is not None:
                for name in artifacts:
                    options.sink.artifact(name, b"discard-me")
            return solve_outcome

        async def get_cleared(self, url: str, clearance: object) -> Any:
            assert not self.is_control
            calls["candidate_gets"] += 1
            if get_cleared_exc is not None:
                raise get_cleared_exc
            return get_cleared_response

        async def get_cleared_unauthenticated(
            self, url: str, *, options: object = None,
        ) -> Any:
            assert self.is_control
            calls["control_gets"] += 1
            if control_exc is not None:
                raise control_exc
            if control_response is not None:
                return control_response
            return _ok_response(
                status=403,
                body='<html>window._cf_chl_opt = {}</html>',
            )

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

    def document(name: str, **fields: Any) -> dict[str, Any]:
        return {"source_sha": sha, "status": "PASS", **fields}

    return {
        "00-final-evidence-manifest.json": document(
            "00", clean_tree=True, reviewed=True,
            full_ci_conclusion="success", full_ci_sha=sha,
        ),
        "01-captured-prefix.json": document(
            "01", prefix_status="full_match", differential_verdict="MATCH",
            matched=13, total=13, fallback=False, continuous=False,
        ),
        "02-captured-listing.json": document(
            "02", full_listing_ready=True, failures_total=0,
            past_end=0, undecoded=0, no_handler=0, faults=0,
            too_many_paths=0, depth_limited=0,
        ),
        "03-captured-installation.json": document(
            "03", built_target=True, prepared_session=True, probe_evidence=True,
        ),
        "04-payload-codec.json": document(
            "04", payload_match=True, codec_match=True, fresh_seed=True,
            origin="Page", stage="Orchestrator", wire="Raw",
        ),
        "05-safari-clean-frame.json": document(
            "05-clean", inline=True, headless_provenance=True,
            schema_valid=True, profile_digest=digest,
        ),
        "05-safari-profile-preflight.json": document(
            "05-preflight", has_jsd_clean_frame=True,
            packaged_profile_digest_matches=True, native_only=True,
            profile_digest=digest,
        ),
        "06-first-post-loopback.json": document(
            "06", request_count=1, retry_count=0,
            origin="Page", stage="Orchestrator", wire="Raw",
            content_type="application/octet-stream", response_status=200,
            content_length_matches=True, body_digest_matches=True,
            response_decode_match=True,
        ),
        "07-acceptance-offline.json": document(
            "07", stale_cookie_rejected=True, missing_freshness_rejected=True,
            wrong_wire_encoding_rejected=True, absent_negative_control_rejected=True,
            all_predicates=True,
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
        for predicate in (
            "content_length_matches", "body_digest_matches", "response_decode_match",
        ):
            documents = _offline_documents()
            documents["06-first-post-loopback.json"][predicate] = False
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


class TestCliExecute:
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
        )
        assert rc == 0
        assert json.loads(capsys.readouterr().out)["status"] == "CLEARED"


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
