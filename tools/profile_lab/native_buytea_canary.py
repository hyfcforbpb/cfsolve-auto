"""Fixed-target native BuyTea ChallengePage canary.

Importing this module has no browser or network side effects.  Real execution
requires the CLI's explicit ``--execute`` flag.  The canary uses only the fixed
authorized target and emits only safe categories and fixed-shape integer counts.
It never emits raw exception text, URLs, names, cookies, tokens, response bodies
or artifacts.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import sys
from pathlib import Path
from typing import Any

from tools.profile_lab.native_capture import NativeCapture

# Fixed authorized target — ChallengePage only.
TARGET_URL = "https://challenge.buytea.xyz/resources/js-protected"
PROFILE_PATH = "profiles/safari-26-ios.json"
ANSWERS_PATH = "profiles/safari-26-ios/challenge-page-answers.json"

DEFAULT_TIMEOUT = 120
MIN_TIMEOUT = 1
MAX_TIMEOUT = 300

# The exact install_shapes fields in fixed order.
SHAPE_FIELDS = (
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

DISPATCH_SHAPE_FIELDS = (
    "calls",
    "machine_args",
    "field_args",
    "direct",
    "member",
    "plain_targets",
    "selector_targets",
    "embedded_switches",
    "returning_calls",
    "array_tables",
    "if_branches",
    "target_functions",
    "loops",
    "numeric_comparisons",
    "machine_calls",
    "returns",
    "nested_functions",
)

# Native exception type names that are safe to expose without their messages.
NATIVE_CATEGORIES = frozenset({
    "BlockedError",
    "ChallengedError",
    "ConfigError",
    "CfSolveError",
    "NetworkError",
    "NotChallengedError",
    "RejectedError",
    "SinkError",
    "TimeoutError",
    "UnsupportedError",
})

# Allowlisted fallback categories.
SAFE_CATEGORIES = NATIVE_CATEGORIES | frozenset({
    "native_unavailable",
    "profile_load_failed",
    "construction_failed",
    "solve_failed",
    "solve_timeout",
    "not_cleared",
    "clearance_empty",
    "get_cleared_failed",
    "get_cleared_timeout",
    "negative_control_unavailable",
    "negative_control_timeout",
    "negative_control_accepted",
    "response_redirect",
    "response_empty",
    "response_error",
    "invalid_timeout",
    "unknown_error",
})

ERROR_STAGES = (
    ("key transform", "key_transform"),
    ("program runner", "runner"),
    ("payload template", "payload_template"),
    ("base64 alphabet", "codec"),
    ("vm class has no constructor", "constructor_missing"),
    ("vm constructor keys", "constructor_symbols"),
    ("sets no program counter register", "constructor_pc"),
    ("sets no dispatch key register", "constructor_key"),
    ("sets no this.", "constructor_field_missing"),
    ("constructor's this.", "constructor_field_type"),
    ("the vm's registers use", "constructor_masks"),
    ("constructor", "constructor"),
    ("array-dispatch", "dispatch_array_call"),
    ("invalid table entry", "dispatch_table_entry"),
    ("array table has elision", "table_elision"),
    ("array table has spread", "table_spread"),
    ("array table", "dispatch_table"),
    ("is reassigned", "table_reassigned"),
    ("is mutated", "table_mutated"),
    ("is not a local variable", "table_nonlocal"),
    ("is not declared as a variable", "table_declaration"),
    ("has no initializer", "table_initializer"),
    ("is not initialized with an array literal", "table_not_array"),
    ("table ", "dispatch_table_resolution"),
    ("dispatch switch is not on a local", "dispatch_discriminant"),
    ("dispatch case is not a number", "dispatch_case_label"),
    ("dispatch case is not an opcode", "dispatch_opcode"),
    ("calls no named handler", "dispatch_callee"),
    ("does not pass the machine", "dispatch_machine_argument"),
    ("passes a non-numeric constant", "dispatch_extra_argument"),
    ("dispatch cases call no handler", "dispatch_trailing_case"),
    ("calls no handler", "dispatch_handler_call"),
    ("has two dispatch cases", "dispatch_duplicate_opcode"),
    ("no handler function", "dispatch_handler"),
    ("dispatch case", "dispatch_case"),
    ("dispatch loop function has no", "dispatch_loop_shape"),
    ("dispatch loop has no handler switch", "dispatch_handler_switch"),
    ("dispatch loop has no switch", "dispatch_loop_shape"),
    ("run function calls no dispatch loop", "dispatch_call"),
    ("dispatch", "dispatch"),
    ("handler", "handler"),
    ("decoder", "decoder"),
    ("intrinsics", "intrinsics"),
    ("setup", "setup"),
)

FLOW_SHAPE_FIELDS = (
    "send_anchors",
    "complete",
    "ambiguous",
    "unsupported",
    "ordered_dispatchers",
    "unsupported_dispatchers",
    "writes",
    "creations",
    "traces",
    "origins",
    "max_fields",
    "challenge_misses",
    "raw_configured",
    "filtered_unconfigured",
    "complete_anchors",
    "unique_signatures",
    "filtered_retry_origins",
)


def _parse_shapes(
    text: str | None,
    marker: str,
    fields: tuple[str, ...],
    *,
    colon_delimited: bool = False,
) -> dict[str, int] | None:
    """Parse one fixed-order integer shape segment without exposing native messages."""
    if not text:
        return None

    body = r"([^\]\s]+)"
    suffix = r"\]?:?" if colon_delimited else r"\]?"
    match = re.search(re.escape(marker) + "=" + body + suffix + r"(?=$|\s)", text)
    if not match:
        return None

    candidate = match.group(1)
    if colon_delimited:
        candidate = candidate.removesuffix(":")
    pairs = candidate.split(",")
    if len(pairs) != len(fields):
        return None

    result: dict[str, int] = {}
    for pair, expected_key in zip(pairs, fields):
        pair = pair.strip()
        if ":" not in pair:
            return None
        key, _, value_str = pair.partition(":")
        key = key.strip()
        value_str = value_str.strip()
        if key != expected_key:
            return None
        if not re.fullmatch(r"\d+", value_str):
            return None
        result[key] = int(value_str)

    return result


def parse_install_shapes(text: str | None) -> dict[str, int] | None:
    """Extract all install-shape counters in their required order."""
    return _parse_shapes(text, "install_shapes", SHAPE_FIELDS)


def parse_flow_shapes(text: str | None) -> dict[str, int] | None:
    """Extract source-free backward-flow counters in their required order."""
    return _parse_shapes(text, "flow_shapes", FLOW_SHAPE_FIELDS, colon_delimited=True)


def parse_dispatch_shapes(text: str | None) -> dict[str, int] | None:
    """Extract source-free run/dispatch call counters in their required order."""
    return _parse_shapes(text, "dispatch_shapes", DISPATCH_SHAPE_FIELDS, colon_delimited=True)


def categorize_error(exc: BaseException) -> str:
    """Map an exception to a safe, allowlisted category string."""
    type_name = type(exc).__name__
    if type_name in NATIVE_CATEGORIES:
        return type_name
    message = str(exc).lower()
    if "timeout" in message or "timed out" in message:
        return "solve_timeout"
    if isinstance(exc, (ImportError, ModuleNotFoundError)):
        return "native_unavailable"
    if isinstance(exc, FileNotFoundError):
        return "profile_load_failed"
    if "install_shapes=" in str(exc):
        return "construction_failed"
    if isinstance(exc, (RuntimeError, ValueError)):
        return "solve_failed"
    return "unknown_error"


def error_stage(exc: BaseException) -> str:
    """Return a fixed protocol-stage label without exposing the native message."""
    message = str(exc).lower()
    for marker, stage in ERROR_STAGES:
        if marker in message:
            return stage
    return "unclassified"


def _parse_target_rejection(text: str) -> str | None:
    """Extract target_rejection class from native error text.

    Returns a safe enum string or None. Never exposes raw names or messages.
    """
    lower = text.lower()
    if "ambiguous key-transform factory" in lower:
        return "ambiguous"
    if "unresolvedcallee" in lower:
        return "unknown_callee"
    if "unsupporteddynamiccode" in lower:
        return "unsupported_dynamic_code"
    if "probemismatch" in lower:
        return "probe_mismatch"
    if "budgetexceeded" in lower:
        return "budget_exceeded"
    return None


def _parse_factory_source_count(text: str) -> int | None:
    """Extract factory source count from native error text.

    Looks for [factory_sources:N] pattern. Returns None if not found.
    """
    match = re.search(r"\[factory_sources:(\d+)\]", text)
    if match:
        return int(match.group(1))
    return None


def _failure(exc: BaseException) -> dict[str, Any]:
    result: dict[str, Any] = {
        "status": "FAILED",
        "category": categorize_error(exc),
        "stage": error_stage(exc),
    }
    text = str(exc)
    shapes = parse_install_shapes(text)
    if shapes is not None:
        result["install_shapes"] = shapes
    flow_shapes = parse_flow_shapes(text)
    if flow_shapes is not None:
        result["flow_shapes"] = flow_shapes
    dispatch_shapes = parse_dispatch_shapes(text)
    if dispatch_shapes is not None:
        result["dispatch_shapes"] = dispatch_shapes
    # Bounded fixed-shape diagnostics for target rejection and factory sources.
    rejection = _parse_target_rejection(text)
    if rejection is not None:
        result["target_rejection"] = rejection
    factory_count = _parse_factory_source_count(text)
    if factory_count is not None:
        result["factory_source_count"] = factory_count
    # Extract transport_error_kind from NetworkError if present
    transport_kind = getattr(exc, "transport_error_kind", None)
    if transport_kind is not None and isinstance(transport_kind, str):
        # Validate against allowlisted categories
        allowed = {"dns", "connect", "tls", "timeout", "body", "decode", "certificate", "proxy", "other"}
        if transport_kind in allowed:
            result["transport_error_kind"] = transport_kind
    return result


def _has_cf_clearance(clearance: object) -> bool:
    """Check the actual cookie list without retaining or emitting its values."""
    cookies = getattr(clearance, "cookies", ())
    return any(
        getattr(cookie, "name", None) == "cf_clearance"
        and isinstance(getattr(cookie, "value", None), str)
        and bool(cookie.value.strip())
        for cookie in cookies
    )


def _accepted_response(response: Any) -> bool:
    """Apply the same final-page predicate to candidate and control responses."""
    html = response.text()
    return (
        200 <= response.status < 300
        and bool(html.strip())
        and NativeCapture._accepted_page(html)
        and NativeCapture._same_origin(TARGET_URL, response.url)
    )


def run_canary(
    *,
    _native: Any = None,
    _profile_loader: Any = None,
    timeout: int = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Execute the canary against the fixed target.

    Uses dependency injection for testability: _native is the native module
    (must have .Browser and .Options), _profile_loader returns (profile, answers).
    Successful acceptance also requires the fresh-jar, no-clearance native GET.
    Never prints raw exception text, URLs, cookies, tokens or body.
    """
    if _native is None:
        return {"status": "FAILED", "category": "native_unavailable"}

    if _profile_loader is None:
        return {"status": "FAILED", "category": "profile_load_failed"}

    try:
        profile, answers = _profile_loader()
    except Exception:
        return {"status": "FAILED", "category": "profile_load_failed"}

    native = _native

    async def _solve() -> dict[str, Any]:
        # Construct browser
        try:
            browser = native.Browser.from_json(dict(profile), None, dict(answers))
        except Exception as exc:
            return _failure(exc)

        # Solve
        try:
            outcome = await asyncio.wait_for(
                browser.solve(TARGET_URL, options=native.Options()),
                timeout,
            )
        except asyncio.TimeoutError:
            return {"status": "FAILED", "category": "solve_timeout"}
        except Exception as exc:
            return _failure(exc)

        if not outcome.is_cleared:
            return {"status": "NOT_CLEARED", "category": "not_cleared"}

        clearance = outcome.clearance
        value = getattr(clearance, "clearance", None)
        if (
            clearance is None
            or not isinstance(value, str)
            or not value.strip()
            or not _has_cf_clearance(clearance)
        ):
            return {"status": "FAILED", "category": "clearance_empty"}

        # get_cleared
        try:
            response = await asyncio.wait_for(
                browser.get_cleared(TARGET_URL, clearance),
                timeout,
            )
            if not _accepted_response(response):
                return {
                    "status": "FAILED",
                    "category": "response_error",
                    "stage": "get_cleared",
                }
        except (asyncio.TimeoutError, TimeoutError):
            return {
                "status": "FAILED",
                "category": "get_cleared_timeout",
                "stage": "get_cleared",
            }
        except Exception as exc:
            result = _failure(exc)
            result["stage"] = "get_cleared"
            return result

        # A separate browser performs one plain GET. The native method creates
        # a new client and empty jar, receives no clearance, and never solves.
        try:
            control = native.Browser.from_json(dict(profile), None, None)
        except Exception as exc:
            result = _failure(exc)
            result.update(stage="negative_control", negative_control="INCONCLUSIVE")
            return result

        control_get = getattr(control, "get_cleared_unauthenticated", None)
        if not callable(control_get):
            return {
                "status": "FAILED",
                "category": "negative_control_unavailable",
                "stage": "negative_control",
                "negative_control": "INCONCLUSIVE",
            }

        try:
            control_response = await asyncio.wait_for(
                control_get(TARGET_URL),
                timeout,
            )
            control_accepted = _accepted_response(control_response)
        except (asyncio.TimeoutError, TimeoutError):
            return {
                "status": "FAILED",
                "category": "negative_control_timeout",
                "stage": "negative_control",
                "negative_control": "INCONCLUSIVE",
            }
        except Exception as exc:
            result = _failure(exc)
            result.update(stage="negative_control", negative_control="INCONCLUSIVE")
            return result

        if control_accepted:
            return {
                "status": "FAILED",
                "category": "negative_control_accepted",
                "stage": "negative_control",
                "negative_control": "FAIL",
            }

        return {
            "status": "CLEARED",
            "clearance_nonempty": True,
            "get_cleared_status": response.status,
            "normal_page": True,
            "negative_control": "PASS",
        }

    try:
        return asyncio.run(_solve())
    except Exception as exc:
        return {"status": "FAILED", "category": categorize_error(exc)}


def _default_profile_loader() -> tuple[dict[str, Any], dict[str, Any]]:
    """Load the fixed Safari profile and challenge-page answers."""
    profile = json.loads(Path(PROFILE_PATH).read_text(encoding="utf-8"))
    answers = json.loads(Path(ANSWERS_PATH).read_text(encoding="utf-8"))
    return profile, answers


def main(
    argv: list[str] | None = None,
    *,
    _native: Any = None,
    _profile_loader: Any = None,
) -> int:
    """CLI entry point.

    Without --execute: print OBSERVED_NOT_RUN and return 2.
    With --execute: run canary, return 0 only on CLEARED, 1 on failure/NOT_CLEARED.
    Invalid timeout: return 2 with safe output.
    """
    parser = argparse.ArgumentParser(
        description="Fixed-target native BuyTea ChallengePage canary",
    )
    parser.add_argument(
        "--execute",
        action="store_true",
        help="Actually execute the canary (required for any network activity)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT,
        help=f"Timeout in seconds ({MIN_TIMEOUT}–{MAX_TIMEOUT}, default: {DEFAULT_TIMEOUT})",
    )
    args = parser.parse_args(argv)

    if not args.execute:
        print(json.dumps({"status": "OBSERVED_NOT_RUN"}))
        return 2

    if args.timeout < MIN_TIMEOUT or args.timeout > MAX_TIMEOUT:
        print(json.dumps({"status": "FAILED", "category": "invalid_timeout"}))
        return 2

    # Resolve native module
    native = _native
    if native is None:
        try:
            import cfsolve_auto_native as native_mod
            native = native_mod
        except ImportError:
            pass  # native stays None → run_canary returns native_unavailable

    loader = _profile_loader or _default_profile_loader

    result = run_canary(
        _native=native,
        _profile_loader=loader,
        timeout=args.timeout,
    )
    print(json.dumps(result))

    if result.get("status") == "CLEARED":
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
