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
import contextlib
import hashlib
import io
import json
import multiprocessing
import queue as queue_module
import re
import subprocess
import sys
import time
import zipfile
from pathlib import Path
from typing import Any

from tools.profile_lab.jsd_clean_frame import validate_clean_frame
from tools.profile_lab.native_capture import NativeCapture

# Fixed authorized target — ChallengePage only.
TARGET_URL = "https://challenge.buytea.xyz/resources/js-protected"
PROFILE_PATH = "profiles/safari-26-ios.json"
PACKAGED_PROFILE_PATH = "python/cfsolve_auto_native/profiles/safari-26-ios.json"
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
    "overall_timeout",
    "offline_preflight_failed",
    "process_result_invalid",
    "process_result_missing",
    "process_child_error",
    "negative_control_unavailable",
    "negative_control_timeout",
    "negative_control_accepted",
    "profile_preflight_failed",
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


def _has_valid_clearance(clearance: object) -> bool:
    value = getattr(clearance, "clearance", None)
    return (
        clearance is not None
        and isinstance(value, str)
        and bool(value.strip())
        and _has_cf_clearance(clearance)
    )


class _EvidenceSink:
    """Retain only fixed event names/counts from one solve; discard all bodies."""

    def __init__(self) -> None:
        self.names: set[str] = set()
        self.counts = {
            "page.html": 0,
            "jsd-payload.json": 0,
            "clearance-form.json": 0,
        }

    def artifact(self, name: str, contents: bytes) -> None:
        self.names.add(name)
        if name in self.counts:
            self.counts[name] += 1

    def progress(self, message: str) -> None:
        return


def _apply_freshness(
    result: dict[str, Any], evidence: _EvidenceSink, *, direct_jsd: bool,
) -> None:
    direct_count = evidence.counts["jsd-payload.json"] if direct_jsd else 0
    challenge_events = evidence.counts["page.html"] + direct_count
    clearance_events = evidence.counts["clearance-form.json"] + direct_count
    result.update(
        fresh_challenge_observed=challenge_events > 0,
        fresh_clearance_observed=clearance_events > 0,
        fresh_challenge_events=challenge_events,
        fresh_clearance_events=clearance_events,
    )


def _freshness_failure(result: dict[str, Any]) -> dict[str, Any] | None:
    if not result["fresh_challenge_observed"]:
        result.update(status="NO_CURRENT_CHALLENGE", stage="fresh_challenge")
        return result
    if not result["fresh_clearance_observed"]:
        result.update(status="NO_CURRENT_CLEARANCE", stage="fresh_clearance")
        return result
    return None


def _accepted_response(response: Any, target: str = TARGET_URL) -> bool:
    """Apply the same final-page predicate to candidate and control responses."""
    html = response.text()
    return (
        200 <= response.status < 300
        and bool(html.strip())
        and NativeCapture._accepted_page(html)
        and NativeCapture._same_origin(target, response.url)
    )


def _validate_fixed_profile(profile: dict[str, Any]) -> None:
    frame = profile.get("jsd_clean_frame")
    if not isinstance(frame, dict):
        raise ValueError("fixed profile requires an inline JSD clean frame")
    validation = validate_clean_frame(frame)
    if any(validation["counts"][root] == 0 for root in ("window", "navigator", "document")):
        raise ValueError("fixed profile clean frame lacks required roots")
    note = profile.get("jsd_profile_note")
    if not isinstance(note, str) or "headless" not in note:
        raise ValueError("fixed profile lacks truthful headless provenance")


def _profile_preflight_failure() -> dict[str, Any]:
    return {
        "status": "FAILED",
        "category": "profile_preflight_failed",
        "stage": "profile_preflight",
    }


_OFFLINE_ARTIFACTS = (
    "00-final-evidence-manifest.json",
    "01-captured-prefix.json",
    "02-captured-listing.json",
    "03-captured-installation.json",
    "04-payload-codec.json",
    "05-safari-clean-frame.json",
    "05-safari-profile-preflight.json",
    "06-first-post-loopback.json",
    "07-acceptance-offline.json",
)


def _offline_failure(filename: str) -> dict[str, Any]:
    return {"status": "FAILED", "stage": filename.removesuffix(".json")}


_INT = ("integer",)
_NONNEGATIVE = ("nonnegative",)
_NULLABLE_NONNEGATIVE = ("nullable_nonnegative",)
_POSITIVE = ("positive",)
_SHA256 = ("sha256",)
_CONTINUATION = ("continuation",)

_STATE_SCHEMA = {
    "pc": _INT,
    "input_key": _INT,
    "decoder_pc": _INT,
    "decoder_input_key": _INT,
    "opcode": _INT,
    "normal_next_pc": _NULLABLE_NONNEGATIVE,
    "normal_next_input_key": _INT,
    "continuation": _CONTINUATION,
}
_ENTRY_SCHEMA = {
    "seq": _NONNEGATIVE,
    "captured": _STATE_SCHEMA,
    "native": _STATE_SCHEMA,
    "next_total": 1,
    "next_truncated": False,
    "outcome": "proof",
}
_ORACLE_POSITION_SCHEMA = {"pc": _NONNEGATIVE, "inputKey": _NONNEGATIVE}
_ORACLE_NEXT_SCHEMA = {"pc": _NULLABLE_NONNEGATIVE, "inputKey": _NONNEGATIVE}
_ORACLE_STEP_SCHEMA = {
    "seq": _NONNEGATIVE,
    "entry": _ORACLE_POSITION_SCHEMA,
    "decoderPost": _ORACLE_POSITION_SCHEMA,
    "opcode": _NONNEGATIVE,
    "next": _ORACLE_NEXT_SCHEMA,
    "captured": True,
}
_PROBE_SCHEMA = {
    "name": "probe",
    "input_bytes": 32,
    "output_bytes": 32,
    "output_sha256": _SHA256,
    "xor_consistent": True,
    "deterministic": True,
    "independent_instance": ("boolean",),
}
_CODEC_SCHEMA = {
    "name": "codec",
    "native_sha256": _SHA256,
    "independent_sha256": _SHA256,
}
_CASE_SCHEMA = {
    "name": "case",
    "status": "status",
    "stage": "stage",
    "exit_code": _NONNEGATIVE,
    "candidate_solves": _NONNEGATIVE,
    "candidate_gets": _NONNEGATIVE,
    "control_gets": _NONNEGATIVE,
    "control_solves": _NONNEGATIVE,
    "transport_kind": "transport_kind",
    "negative_control": "negative_control",
    "sanitized": True,
}

_IDENTITY_SCHEMA = {
    "route": "/resources/js-protected",
    "head_sha": ("git_sha",),
    "source_sha": ("git_sha",),
    "source_sha256": _SHA256,
    "program_sha256": _SHA256,
    "capture_sha256": _SHA256,
    "oracle_sha256": _SHA256,
    "native_build_sha256": _SHA256,
    "native_runner_sha256": _SHA256,
    "full_ci_run_id": _POSITIVE,
    "full_ci_sha": ("git_sha",),
    "profile_sha256": _SHA256,
    "wheel_sha256": _SHA256,
}
_IDENTITY_FIELDS = frozenset(_IDENTITY_SCHEMA)


def _document_schema(fields: dict[str, Any]) -> dict[str, Any]:
    return {**_IDENTITY_SCHEMA, "status": "PASS", **fields}


_DOCUMENT_SCHEMAS = {
    "00-final-evidence-manifest.json": _document_schema({
        "clean_tree": True,
        "reviewed": True,
        "full_ci_conclusion": "success",
        "prefix_steps": _POSITIVE,
        "program_bytes": _POSITIVE,
        "program_fnv1a64": _NONNEGATIVE,
    }),
    "01-captured-prefix.json": _document_schema({
        "prefix_status": "full_match",
        "differential_verdict": "MATCH",
        "matched": _POSITIVE,
        "total": _POSITIVE,
        "fallback": False,
        "continuous": False,
        "unfollowed": 0,
        "throwing": 0,
        "failures": 0,
        "static_fallbacks": 0,
        "entries": [_ENTRY_SCHEMA],
        "oracle_steps": [_ORACLE_STEP_SCHEMA],
    }),
    "02-captured-listing.json": _document_schema({
        "full_listing_ready": True,
        "failures_total": 0,
        "past_end": 0,
        "undecoded": 0,
        "no_handler": 0,
        "faults": 0,
        "too_many_paths": 0,
        "depth_limited": 0,
        "unfollowed": 0,
        "throwing": 0,
        "static_find_calls": 0,
        "static_machine_calls": 0,
        "static_entry_retries": 0,
        "root_pc": _NONNEGATIVE,
        "root_input_key": _NONNEGATIVE,
        "root_opcode": _NONNEGATIVE,
        "initialization_instructions": _POSITIVE,
    }),
    "03-captured-installation.json": _document_schema({
        "built_target": True,
        "prepared_session": True,
        "factory_binding_count": 1,
        "factory_source_sha256": _SHA256,
        "call_result_sha256": _SHA256,
        "target_sink_sha256": _SHA256,
        "probe_contract": [_PROBE_SCHEMA],
        "same_instance_deterministic": True,
        "independent_instance_deterministic": True,
        "zero_probe_halves_equal": True,
        "secret_bytes": 16,
        "bounded_factory_execution": True,
        "static_fallbacks": 0,
        "program_bytes": _POSITIVE,
        "program_fnv1a64": _NONNEGATIVE,
    }),
    "04-payload-codec.json": _document_schema({
        "ordered_field_count": _POSITIVE,
        "ordered_fields_sha256": _SHA256,
        "oracle_ordered_fields_sha256": _SHA256,
        "evaluated_values_sha256": _SHA256,
        "oracle_evaluated_values_sha256": _SHA256,
        "write_order_sha256": _SHA256,
        "oracle_write_order_sha256": _SHA256,
        "codec_vectors": [_CODEC_SCHEMA],
        "fresh_seed": True,
        "send_anchor_bound": True,
        "origin": "Page",
        "stage": "Orchestrator",
        "wire": "Raw",
        "raw_envelope_sha256": _SHA256,
    }),
    "05-safari-clean-frame.json": _document_schema({
        "inline": True,
        "headless_provenance": True,
        "schema_valid": True,
        "profile_digest": _SHA256,
        "capture_mode": "headless",
        "window_root": True,
        "navigator_root": True,
        "document_root": True,
        "cookie_placeholder": True,
        "path_to_typed_values": True,
    }),
    "05-safari-profile-preflight.json": _document_schema({
        "has_jsd_clean_frame": True,
        "packaged_profile_digest_matches": True,
        "native_only": True,
        "profile_digest": _SHA256,
        "native_build_sha256": _SHA256,
        "native_runner_sha256": _SHA256,
        "wheel_sha256": _SHA256,
    }),
    "06-first-post-loopback.json": _document_schema({
        "request_count": 1,
        "retry_count": 0,
        "origin": "Page",
        "stage": "Orchestrator",
        "wire": "Raw",
        "content_type": "application/octet-stream",
        "response_status": _POSITIVE,
        "content_length": _NONNEGATIVE,
        "body_bytes": _NONNEGATIVE,
        "body_sha256": _SHA256,
        "expected_body_sha256": _SHA256,
        "response_program_sha256": _SHA256,
        "expected_response_program_sha256": _SHA256,
        "origin_header": "same-origin",
        "referer_header": "page",
        "cf_chl_header": "present-redacted",
        "header_order": "orchestrator_raw_post",
    }),
    "07-acceptance-offline.json": _document_schema({
        "stale_cookie_rejected": True,
        "missing_freshness_rejected": True,
        "wrong_wire_encoding_rejected": True,
        "absent_negative_control_rejected": True,
        "all_predicates": True,
        "failed_tests": 0,
        "tests_passed": _POSITIVE,
        "cases": [_CASE_SCHEMA],
    }),
}

_PROBE_NAMES = (
    "zero", "ramp", "alternate", "repeated_zero",
    "independent_zero", "independent_alternate",
)
_CODEC_NAMES = (
    "json", "deflate", "framing", "padding", "key",
    "rsa", "encrypted_frame", "base64", "raw_envelope",
)
def _expected_case(
    name: str,
    status: str,
    stage: str,
    exit_code: int = 1,
    *,
    candidate_solves: int = 1,
    candidate_gets: int = 0,
    control_gets: int = 0,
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
        "control_solves": 0,
        "transport_kind": transport_kind,
        "negative_control": negative_control,
        "sanitized": True,
    }


_EXPECTED_CASES = [
    _expected_case("missing_challenge", "NO_CURRENT_CHALLENGE", "fresh_challenge"),
    _expected_case("missing_freshness", "NO_CURRENT_CLEARANCE", "fresh_clearance"),
    _expected_case("wrong_event", "NO_CURRENT_CHALLENGE", "fresh_challenge"),
    _expected_case("stale_cookie", "NO_CURRENT_CHALLENGE", "fresh_challenge"),
    _expected_case("blank_cookie", "FAILED", "clearance_empty"),
    _expected_case("wrong_cookie", "FAILED", "clearance_empty"),
    _expected_case("non_2xx", "FAILED", "get_cleared", candidate_gets=1),
    _expected_case("redirect", "FAILED", "get_cleared", candidate_gets=1),
    _expected_case("cross_origin", "FAILED", "get_cleared", candidate_gets=1),
    _expected_case("empty_body", "FAILED", "get_cleared", candidate_gets=1),
    _expected_case("challenge_markers", "FAILED", "get_cleared", candidate_gets=1),
    _expected_case("accepted_control", "FAILED", "negative_control", candidate_gets=1, control_gets=1, negative_control="FAIL"),
    _expected_case("error_control", "FAILED", "negative_control", candidate_gets=1, control_gets=1, transport_kind="connect", negative_control="INCONCLUSIVE"),
    _expected_case("timeout_control", "FAILED", "negative_control_timeout", candidate_gets=1, control_gets=1, negative_control="INCONCLUSIVE"),
    _expected_case("absent_negative_control", "FAILED", "negative_control_unavailable", candidate_gets=1, negative_control="INCONCLUSIVE"),
    _expected_case("wrong_wire", "FAILED", "06-first-post-loopback", 2, candidate_solves=0),
    _expected_case("secret_diagnostics", "FAILED", "unclassified"),
    _expected_case("success", "CLEARED", "accepted", 0, candidate_gets=1, control_gets=1, negative_control="PASS"),
]
for _boundary, _stage in (("solve", "unclassified"), ("get", "get_cleared"), ("control", "negative_control")):
    for _kind in ("dns", "connect", "tls", "timeout", "body", "decode", "certificate", "proxy", "other"):
        _EXPECTED_CASES.append(_expected_case(
            f"{_boundary}_transport_{_kind}",
            "FAILED",
            _stage,
            candidate_gets=int(_boundary != "solve"),
            control_gets=int(_boundary == "control"),
            transport_kind=_kind,
            negative_control="INCONCLUSIVE" if _boundary == "control" else "NOT_RUN",
        ))
_EXPECTED_CASE_NAMES = frozenset(case["name"] for case in _EXPECTED_CASES)
_TRANSPORT_KINDS = frozenset({"none", "dns", "connect", "tls", "timeout", "body", "decode", "certificate", "proxy", "other"})
_PROHIBITED_KEYS = {
    "body", "cf_chl", "cf_clearance", "contents", "cookie", "cookies",
    "html", "plaintext", "private_key", "program", "raw", "script", "seed",
    "source", "token",
}
_PROHIBITED_TEXT = (
    "://", "bearer ", "cf-chl=", "cf_clearance=", "cookie=", "cookie:",
    "set-cookie", "private key", "token=", "<html", "{{secret_",
)


def _safe_recursive(value: Any) -> bool:
    if isinstance(value, dict):
        return all(
            isinstance(key, str)
            and key not in _PROHIBITED_KEYS
            and _safe_recursive(item)
            for key, item in value.items()
        )
    if isinstance(value, list):
        return all(_safe_recursive(item) for item in value)
    if isinstance(value, str):
        lowered = value.lower()
        return not any(marker in lowered for marker in _PROHIBITED_TEXT)
    return value is None or type(value) in (bool, int)


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _matches_schema(value: Any, schema: Any) -> bool:
    if isinstance(schema, dict):
        return (
            isinstance(value, dict)
            and set(value) == set(schema)
            and all(_matches_schema(value[key], schema[key]) for key in schema)
        )
    if isinstance(schema, list):
        return (
            isinstance(value, list)
            and len(schema) == 1
            and all(_matches_schema(item, schema[0]) for item in value)
        )
    if schema == _INT:
        return type(value) is int
    if schema == _NONNEGATIVE:
        return type(value) is int and value >= 0
    if schema == _NULLABLE_NONNEGATIVE:
        return value is None or (type(value) is int and value >= 0)
    if schema == _POSITIVE:
        return type(value) is int and value > 0
    if schema == _SHA256:
        return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None
    if schema == ("git_sha",):
        return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{40}", value) is not None
    if schema == _CONTINUATION:
        return value in ("Next", "Return")
    if schema == ("boolean",):
        return type(value) is bool
    if schema == "probe":
        return value in _PROBE_NAMES
    if schema == "codec":
        return value in _CODEC_NAMES
    if schema == "case":
        return value in _EXPECTED_CASE_NAMES
    if schema == "stage":
        return isinstance(value, str) and bool(value)
    if schema == "transport_kind":
        return value in _TRANSPORT_KINDS
    if schema == "negative_control":
        return value in {"PASS", "FAIL", "INCONCLUSIVE", "NOT_RUN"}
    if schema == "status":
        return isinstance(value, str) and bool(value)
    if type(schema) is bool:
        return value is schema
    if type(schema) is int:
        return type(value) is int and value == schema
    return type(value) is str and value == schema


def validate_offline_evidence(
    directory: Path,
    *,
    expected_source_sha: str | None = None,
    runtime: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate an exact, sanitized, independently cross-bound G0-G6 bundle."""
    try:
        entries = list(directory.iterdir())
    except OSError:
        return {"status": "FAILED", "stage": "offline_evidence"}
    if any(
        entry.is_symlink() or not entry.is_file() or entry.name not in _OFFLINE_ARTIFACTS
        for entry in entries
    ):
        return {"status": "FAILED", "stage": "offline_evidence"}

    documents: dict[str, dict[str, Any]] = {}
    for name in _OFFLINE_ARTIFACTS:
        try:
            raw = (directory / name).read_bytes()
            if len(raw) > 131072:
                return _offline_failure(name)
            document = json.loads(raw, object_pairs_hook=_unique_json_object)
        except (OSError, UnicodeError, ValueError):
            return _offline_failure(name)
        if not _matches_schema(document, _DOCUMENT_SCHEMAS[name]) or not _safe_recursive(document):
            return _offline_failure(name)
        documents[name] = document

    manifest = documents["00-final-evidence-manifest.json"]
    source_sha = manifest["source_sha"]
    if (
        (expected_source_sha is not None and source_sha != expected_source_sha)
        or manifest["head_sha"] != source_sha
        or manifest["full_ci_sha"] != source_sha
        or any(document["source_sha"] != source_sha for document in documents.values())
    ):
        return {"status": "FAILED", "stage": "source_identity"}
    for name, document in documents.items():
        if any(document[field] != manifest[field] for field in _IDENTITY_FIELDS):
            return _offline_failure(name)

    if runtime is not None:
        runtime_schema = {
            "head_sha": ("git_sha",),
            "clean_tree": ("boolean",),
            "native_build_sha256": _SHA256,
            "native_runner_sha256": _SHA256,
            "native_wheel_sha256": _SHA256,
            "profile_sha256": _SHA256,
        }
        if not _matches_schema(runtime, runtime_schema):
            return {"status": "FAILED", "stage": "native_identity"}
        if runtime["head_sha"] != source_sha or runtime["clean_tree"] is not True:
            return {"status": "FAILED", "stage": "source_identity"}
        if any(
            manifest[manifest_field] != runtime[runtime_field]
            for manifest_field, runtime_field in (
                ("native_build_sha256", "native_build_sha256"),
                ("native_runner_sha256", "native_runner_sha256"),
                ("wheel_sha256", "native_wheel_sha256"),
                ("profile_sha256", "profile_sha256"),
            )
        ):
            return {"status": "FAILED", "stage": "native_identity"}

    prefix = documents["01-captured-prefix.json"]
    oracle = prefix["oracle_steps"]
    total = len(oracle)
    chain = prefix["entries"]
    if (
        total != 13
        or manifest["prefix_steps"] != total
        or prefix["matched"] != total
        or prefix["total"] != total
        or len(chain) != total
        or any(step["seq"] != index for index, step in enumerate(oracle))
        or any(entry["seq"] != index for index, entry in enumerate(chain))
        or any(entry["captured"] != entry["native"] for entry in chain)
    ):
        return _offline_failure("01-captured-prefix.json")
    for entry, oracle_step in zip(chain, oracle):
        expected = {
            "pc": oracle_step["entry"]["pc"],
            "input_key": oracle_step["entry"]["inputKey"],
            "decoder_pc": oracle_step["decoderPost"]["pc"],
            "decoder_input_key": oracle_step["decoderPost"]["inputKey"],
            "opcode": oracle_step["opcode"],
            "normal_next_pc": oracle_step["next"]["pc"],
            "normal_next_input_key": oracle_step["next"]["inputKey"],
            "continuation": "Return" if oracle_step["next"]["pc"] is None else "Next",
        }
        if entry["captured"] != expected:
            return _offline_failure("01-captured-prefix.json")
    for current, following in zip(oracle, oracle[1:]):
        if (
            current["next"]["pc"] is None
            or current["next"]["pc"] != following["entry"]["pc"]
            or current["next"]["inputKey"] != following["entry"]["inputKey"]
        ):
            return _offline_failure("01-captured-prefix.json")
    terminal = oracle[-1]
    if (
        terminal["next"]["pc"] is not None
        or terminal["next"]["inputKey"] != 211
    ):
        return _offline_failure("01-captured-prefix.json")

    listing = documents["02-captured-listing.json"]
    root = chain[0]["captured"]
    if (
        listing["root_pc"] != root["pc"]
        or listing["root_input_key"] != root["input_key"]
        or listing["root_opcode"] != root["opcode"]
        or listing["initialization_instructions"] != total
    ):
        return _offline_failure("02-captured-listing.json")

    installation = documents["03-captured-installation.json"]
    if (
        tuple(probe["name"] for probe in installation["probe_contract"]) != _PROBE_NAMES
        or installation["program_bytes"] != manifest["program_bytes"]
        or installation["program_fnv1a64"] != manifest["program_fnv1a64"]
    ):
        return _offline_failure("03-captured-installation.json")

    payload = documents["04-payload-codec.json"]
    if (
        payload["ordered_fields_sha256"] != payload["oracle_ordered_fields_sha256"]
        or payload["evaluated_values_sha256"] != payload["oracle_evaluated_values_sha256"]
        or payload["write_order_sha256"] != payload["oracle_write_order_sha256"]
        or tuple(vector["name"] for vector in payload["codec_vectors"]) != _CODEC_NAMES
        or any(
            vector["native_sha256"] != vector["independent_sha256"]
            for vector in payload["codec_vectors"]
        )
    ):
        return _offline_failure("04-payload-codec.json")

    clean = documents["05-safari-clean-frame.json"]
    packaged = documents["05-safari-profile-preflight.json"]
    if (
        clean["profile_digest"] != manifest["profile_sha256"]
        or packaged["profile_digest"] != manifest["profile_sha256"]
        or packaged["native_build_sha256"] != manifest["native_build_sha256"]
        or packaged["native_runner_sha256"] != manifest["native_runner_sha256"]
        or packaged["wheel_sha256"] != manifest["wheel_sha256"]
    ):
        return _offline_failure("05-safari-profile-preflight.json")

    loopback = documents["06-first-post-loopback.json"]
    if (
        not 200 <= loopback["response_status"] < 300
        or loopback["content_length"] != loopback["body_bytes"]
        or loopback["body_sha256"] != loopback["expected_body_sha256"]
        or loopback["body_sha256"] != payload["raw_envelope_sha256"]
        or loopback["response_program_sha256"]
        != loopback["expected_response_program_sha256"]
    ):
        return _offline_failure("06-first-post-loopback.json")

    if documents["07-acceptance-offline.json"]["cases"] != _EXPECTED_CASES:
        return _offline_failure("07-acceptance-offline.json")

    return {
        "status": "PASS",
        "source_sha": source_sha,
        "artifacts_total": len(documents),
    }


def _checkout_identity() -> dict[str, Any]:
    root = Path(__file__).resolve().parents[2]

    def git(*arguments: str) -> str:
        completed = subprocess.run(
            ["git", *arguments],
            cwd=root,
            check=True,
            capture_output=True,
            text=True,
            timeout=5,
        )
        return completed.stdout.strip()

    return {
        "head_sha": git("rev-parse", "HEAD"),
        "clean_tree": not git("status", "--porcelain"),
    }


def _collect_runtime_identity(native: Any, wheel_path: Path) -> dict[str, Any]:
    package_file = getattr(native, "__file__", None)
    extension = sys.modules.get("cfsolve_auto_native._native")
    extension_file = getattr(extension, "__file__", None)
    if package_file is None or extension_file is None:
        raise ValueError("installed native build identity is unavailable")
    package = Path(package_file).resolve().parent
    installed_binary = Path(extension_file).resolve()
    installed_profile = package / "profiles" / "safari-26-ios.json"
    profile_bytes = installed_profile.read_bytes()
    build_bytes = installed_binary.read_bytes()
    wheel_bytes = Path(wheel_path).read_bytes()
    with zipfile.ZipFile(Path(wheel_path)) as wheel:
        profile_members = [
            name for name in wheel.namelist()
            if name == "cfsolve_auto_native/profiles/safari-26-ios.json"
        ]
        binary_members = [
            name for name in wheel.namelist()
            if name.startswith("cfsolve_auto_native/_native")
            and name.endswith((".pyd", ".so"))
        ]
        if len(profile_members) != 1 or len(binary_members) != 1:
            raise ValueError("wheel native/profile identity is ambiguous")
        runner_bytes = wheel.read(binary_members[0])
        if wheel.read(profile_members[0]) != profile_bytes:
            raise ValueError("wheel profile bytes differ from the installed profile")
    if runner_bytes != build_bytes:
        raise ValueError("wheel native binary differs from the installed build")
    return {
        **_checkout_identity(),
        "native_build_sha256": hashlib.sha256(build_bytes).hexdigest(),
        "native_runner_sha256": hashlib.sha256(runner_bytes).hexdigest(),
        "native_wheel_sha256": hashlib.sha256(wheel_bytes).hexdigest(),
        "profile_sha256": hashlib.sha256(profile_bytes).hexdigest(),
    }


_PUBLIC_RESULT_KEYS = frozenset({
    "status",
    "category",
    "stage",
    "clearance_nonempty",
    "get_cleared_status",
    "normal_page",
    "negative_control",
    "fresh_challenge_observed",
    "fresh_clearance_observed",
    "fresh_challenge_events",
    "fresh_clearance_events",
    "install_shapes",
    "flow_shapes",
    "dispatch_shapes",
    "target_rejection",
    "factory_source_count",
    "transport_error_kind",
    *SHAPE_FIELDS,
    *FLOW_SHAPE_FIELDS,
    *DISPATCH_SHAPE_FIELDS,
})
_PUBLIC_RESULT_VALUES = SAFE_CATEGORIES | frozenset({
    "CLEARED",
    "FAILED",
    "NOT_CLEARED",
    "TOKEN_ONLY",
    "NO_CURRENT_CHALLENGE",
    "NO_CURRENT_CLEARANCE",
    "OBSERVED_NOT_RUN",
    "PASS",
    "FAIL",
    "INCONCLUSIVE",
    "NOT_RUN",
    "accepted",
    "unclassified",
    "source_identity",
    "native_identity",
    "offline_evidence",
    "offline_evidence_required",
    "overall",
    "process_result",
    "fresh_challenge",
    "fresh_clearance",
    "get_cleared",
    "negative_control",
    "profile_preflight",
    "clearance_empty",
    "ambiguous",
    "unknown_callee",
    "unsupported_dynamic_code",
    "probe_mismatch",
    "budget_exceeded",
    "not_factory",
    "dns",
    "connect",
    "tls",
    "timeout",
    "body",
    "decode",
    "certificate",
    "proxy",
    "other",
    *(stage for _, stage in ERROR_STAGES),
    *(name.removesuffix(".json") for name in _OFFLINE_ARTIFACTS),
})


def _safe_process_value(value: Any) -> bool:
    if isinstance(value, dict):
        return all(
            key in _PUBLIC_RESULT_KEYS and _safe_process_value(item)
            for key, item in value.items()
        )
    if isinstance(value, str):
        return value in _PUBLIC_RESULT_VALUES
    return value is None or type(value) in (bool, int)


def _sanitize_process_payload(payload: Any) -> tuple[int, dict[str, Any]] | None:
    if not isinstance(payload, dict) or set(payload) != {"exit_code", "result"}:
        return None
    exit_code = payload["exit_code"]
    result = payload["result"]
    if type(exit_code) is not int or exit_code not in (0, 1, 2):
        return None
    if not isinstance(result, dict) or not _safe_process_value(result):
        return None
    if (result.get("status") == "CLEARED") != (exit_code == 0):
        return None
    if exit_code == 0:
        if (
            result.get("negative_control") != "PASS"
            or result.get("fresh_challenge_observed") is not True
            or result.get("fresh_clearance_observed") is not True
            or result.get("clearance_nonempty") is not True
            or result.get("normal_page") is not True
            or type(result.get("fresh_challenge_events")) is not int
            or result["fresh_challenge_events"] <= 0
            or type(result.get("fresh_clearance_events")) is not int
            or result["fresh_clearance_events"] <= 0
            or type(result.get("get_cleared_status")) is not int
            or not 200 <= result["get_cleared_status"] < 300
        ):
            return None
    return exit_code, result


def _canary_process_entry(queue: Any, argv: list[str], _mode: Any) -> None:
    try:
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            exit_code = main(argv, _process_child=True)
        payload = {"exit_code": exit_code, "result": json.loads(output.getvalue())}
    except Exception:
        payload = {
            "exit_code": 2,
            "result": {
                "status": "FAILED",
                "category": "process_child_error",
                "stage": "process_result",
            },
        }
    try:
        queue.put(payload, timeout=1)
    finally:
        queue.close()


def _run_spawned_attempt(
    argv: list[str],
    timeout: float,
    *,
    _child_target: Any = None,
    _child_mode: Any = None,
) -> tuple[int, dict[str, Any]]:
    """Bound the entire real attempt with a killable spawn process and Queue."""
    context = multiprocessing.get_context("spawn")
    result_queue = context.Queue(maxsize=1)
    target = _child_target or _canary_process_entry
    process = context.Process(target=target, args=(result_queue, argv, _child_mode))
    outcome: tuple[int, dict[str, Any]] | None = None
    try:
        process.start()
        process.join(timeout)
        if process.is_alive():
            process.terminate()
            process.join(0.5)
            if process.is_alive():
                process.kill()
                process.join(0.5)
            outcome = (2, {
                "status": "FAILED",
                "category": "overall_timeout",
                "stage": "overall",
            })
        else:
            if process.exitcode != 0:
                outcome = (2, {
                    "status": "FAILED",
                    "category": "process_result_invalid",
                    "stage": "process_result",
                })
            else:
                try:
                    payload = result_queue.get(timeout=0.1)
                except queue_module.Empty:
                    outcome = (2, {
                        "status": "FAILED",
                        "category": "process_result_missing",
                        "stage": "process_result",
                    })
                else:
                    sanitized = _sanitize_process_payload(payload)
                    if sanitized is None:
                        outcome = (2, {
                            "status": "FAILED",
                            "category": "process_result_invalid",
                            "stage": "process_result",
                        })
                    else:
                        outcome = sanitized
    except Exception:
        outcome = (2, {
            "status": "FAILED",
            "category": "process_result_invalid",
            "stage": "process_result",
        })
    finally:
        if process.is_alive():
            process.terminate()
            process.join(0.5)
            if process.is_alive():
                process.kill()
                process.join(0.5)
        if not process.is_alive():
            process.close()
        result_queue.cancel_join_thread()
        result_queue.close()
    return outcome


def _is_cancelled() -> bool:
    task = asyncio.current_task()
    return task is not None and task.cancelling() > 0


async def _negative_control(
    control: Any, target: str, timeout: float | None,
) -> dict[str, Any]:
    control_get = getattr(control, "get_cleared_unauthenticated", None)
    if not callable(control_get):
        return {
            "status": "FAILED",
            "category": "negative_control_unavailable",
            "stage": "negative_control",
            "negative_control": "INCONCLUSIVE",
    }
    try:
        request = control_get(target)
        response = await request if timeout is None else await asyncio.wait_for(request, timeout)
        accepted = _accepted_response(response, target)
    except (asyncio.TimeoutError, TimeoutError):
        if _is_cancelled():
            raise
        return {
            "status": "FAILED",
            "category": "negative_control_timeout",
            "stage": "negative_control",
            "negative_control": "INCONCLUSIVE",
        }
    except Exception as exc:
        if _is_cancelled():
            raise
        result = _failure(exc)
        result.update(stage="negative_control", negative_control="INCONCLUSIVE")
        return result
    if accepted:
        return {
            "status": "FAILED",
            "category": "negative_control_accepted",
            "stage": "negative_control",
            "negative_control": "FAIL",
        }
    return {"negative_control": "PASS"}


async def _cleanup_browser(browser: Any) -> None:
    cleanup = getattr(browser, "cleanup", None)
    if not callable(cleanup):
        return
    result = cleanup()
    if hasattr(result, "__await__"):
        await result


def run_canary(
    *,
    _native: Any = None,
    _profile_loader: Any = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Execute one complete canary transaction under a single outer deadline."""
    if _native is None:
        return {"status": "FAILED", "category": "native_unavailable"}
    if _profile_loader is None:
        return {"status": "FAILED", "category": "profile_load_failed"}

    native = _native

    async def _solve() -> dict[str, Any]:
        browsers: list[Any] = []
        try:
            try:
                profile, answers = await asyncio.to_thread(_profile_loader)
            except Exception:
                return {"status": "FAILED", "category": "profile_load_failed"}
            try:
                _validate_fixed_profile(profile)
            except Exception:
                return _profile_preflight_failure()

            try:
                browser = await asyncio.to_thread(
                    native.Browser.from_json, dict(profile), None, dict(answers),
                )
            except Exception as exc:
                return _failure(exc)
            browsers.append(browser)
            try:
                has_clean_frame = browser.has_jsd_clean_frame()
            except Exception:
                return _profile_preflight_failure()
            if not has_clean_frame:
                return _profile_preflight_failure()

            evidence = _EvidenceSink()
            result: dict[str, Any] = {}
            try:
                outcome = await browser.solve(
                    TARGET_URL,
                    options=native.Options(sink=evidence, raw_sink=False),
                )
            except (asyncio.TimeoutError, TimeoutError):
                if _is_cancelled():
                    raise
                return {"status": "FAILED", "category": "solve_timeout"}
            except Exception as exc:
                if _is_cancelled():
                    raise
                return _failure(exc)

            _apply_freshness(result, evidence, direct_jsd=True)
            if not outcome.is_cleared:
                result.update(status="NOT_CLEARED", category="not_cleared")
                return result

            clearance = outcome.clearance
            if not _has_valid_clearance(clearance):
                result.update(status="FAILED", category="clearance_empty")
                return result
            freshness_failure = _freshness_failure(result)
            if freshness_failure is not None:
                return freshness_failure

            try:
                response = await browser.get_cleared(TARGET_URL, clearance)
                if not _accepted_response(response):
                    return {
                        "status": "FAILED",
                        "category": "response_error",
                        "stage": "get_cleared",
                    }
            except (asyncio.TimeoutError, TimeoutError):
                if _is_cancelled():
                    raise
                return {
                    "status": "FAILED",
                    "category": "get_cleared_timeout",
                    "stage": "get_cleared",
                }
            except Exception as exc:
                if _is_cancelled():
                    raise
                result = _failure(exc)
                result["stage"] = "get_cleared"
                return result

            try:
                control = await asyncio.to_thread(
                    native.Browser.from_json, dict(profile), None, None,
                )
            except Exception as exc:
                if _is_cancelled():
                    raise
                result = _failure(exc)
                result.update(stage="negative_control", negative_control="INCONCLUSIVE")
                return result
            browsers.append(control)
            control_result = await _negative_control(control, TARGET_URL, None)
            if control_result["negative_control"] != "PASS":
                return control_result

            result.update({
                "status": "CLEARED",
                "clearance_nonempty": True,
                "get_cleared_status": response.status,
                "normal_page": True,
                "negative_control": "PASS",
            })
            return result
        finally:
            if not _is_cancelled():
                for browser in browsers:
                    await _cleanup_browser(browser)

    async def _outer() -> dict[str, Any]:
        try:
            return await asyncio.wait_for(_solve(), timeout)
        except (asyncio.TimeoutError, TimeoutError):
            return {
                "status": "FAILED",
                "category": "overall_timeout",
                "stage": "overall",
            }

    try:
        return asyncio.run(_outer())
    except Exception as exc:
        return {"status": "FAILED", "category": categorize_error(exc)}


def _default_profile_loader() -> tuple[dict[str, Any], dict[str, Any]]:
    """Load the fixed Safari profile only when source and wheel bytes match."""
    source_bytes = Path(PROFILE_PATH).read_bytes()
    packaged_path = Path(PACKAGED_PROFILE_PATH)
    installed = sys.modules.get("cfsolve_auto_native")
    module_file = getattr(installed, "__file__", None)
    if module_file is not None:
        packaged_path = (
            Path(module_file).resolve().parent / "profiles" / "safari-26-ios.json"
        )
    packaged_bytes = packaged_path.read_bytes()
    if source_bytes != packaged_bytes:
        raise ValueError("packaged profile digest differs from reviewed source")
    profile = json.loads(source_bytes)
    answers = json.loads(Path(ANSWERS_PATH).read_text(encoding="utf-8"))
    return profile, answers


def main(
    argv: list[str] | None = None,
    *,
    _native: Any = None,
    _profile_loader: Any = None,
    _offline_preflight: Any = None,
    _runtime_identity: Any = None,
    _process_child: bool = False,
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
    parser.add_argument(
        "--offline-evidence-dir",
        type=Path,
        help="Directory containing the reviewed sanitized 00–07 offline evidence bundle",
    )
    parser.add_argument(
        "--source-sha",
        help="Full reviewed commit SHA that the offline bundle and this execution must share",
    )
    parser.add_argument(
        "--native-wheel",
        type=Path,
        help="Exact native wheel whose bytes and installed build/profile must match the evidence",
    )
    args = parser.parse_args(argv)

    if not args.execute:
        print(json.dumps({"status": "OBSERVED_NOT_RUN"}))
        return 2

    if args.timeout < MIN_TIMEOUT or args.timeout > MAX_TIMEOUT:
        print(json.dumps({"status": "FAILED", "category": "invalid_timeout"}))
        return 2

    if (
        args.offline_evidence_dir is None or args.source_sha is None
    ) and _offline_preflight is None:
        print(json.dumps({
            "status": "FAILED",
            "category": "offline_preflight_failed",
            "stage": "offline_evidence_required",
        }))
        return 2
    if args.native_wheel is None and _offline_preflight is None and _runtime_identity is None:
        print(json.dumps({
            "status": "FAILED",
            "category": "offline_preflight_failed",
            "stage": "native_identity",
        }))
        return 2

    if not _process_child and all(
        injection is None
        for injection in (_native, _profile_loader, _offline_preflight, _runtime_identity)
    ):
        exit_code, process_result = _run_spawned_attempt(argv, args.timeout)
        print(json.dumps(process_result))
        return exit_code

    # Resolve the native module without constructing a browser or making requests.
    native = _native
    if native is None:
        try:
            import cfsolve_auto_native as native_mod
            native = native_mod
        except ImportError:
            pass

    try:
        if _offline_preflight is None:
            if _runtime_identity is None:
                runtime = _collect_runtime_identity(native, args.native_wheel)
            else:
                runtime = _runtime_identity(native, args.native_wheel)
            offline = validate_offline_evidence(
                args.offline_evidence_dir,
                expected_source_sha=args.source_sha,
                runtime=runtime,
            )
        else:
            offline = _offline_preflight(args.offline_evidence_dir)
    except Exception:
        offline = {"status": "FAILED", "stage": "offline_evidence"}
    if offline.get("status") != "PASS":
        allowed_stages = {
            "source_identity",
            "native_identity",
            "offline_evidence",
            *(name.removesuffix(".json") for name in _OFFLINE_ARTIFACTS),
        }
        stage = offline.get("stage")
        print(json.dumps({
            "status": "FAILED",
            "category": "offline_preflight_failed",
            "stage": stage if stage in allowed_stages else "offline_evidence",
        }))
        return 2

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
