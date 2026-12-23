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


def _fields_match(document: dict[str, Any], **fields: Any) -> bool:
    for key, expected in fields.items():
        value = document.get(key)
        if isinstance(expected, bool):
            if value is not expected:
                return False
        elif type(expected) is int:
            if type(value) is not int or value != expected:
                return False
        elif value != expected:
            return False
    return True


def validate_offline_evidence(
    directory: Path, *, expected_source_sha: str | None = None,
) -> dict[str, Any]:
    """Validate the sanitized G0-G6 bundle before any native execution."""
    documents: dict[str, dict[str, Any]] = {}
    for name in _OFFLINE_ARTIFACTS:
        try:
            raw = (directory / name).read_bytes()
            if len(raw) > 131072:
                return _offline_failure(name)
            document = json.loads(raw)
        except (OSError, UnicodeError, json.JSONDecodeError):
            return _offline_failure(name)
        if not isinstance(document, dict) or not _fields_match(document, status="PASS"):
            return _offline_failure(name)
        documents[name] = document

    source_sha = documents[_OFFLINE_ARTIFACTS[0]].get("source_sha")
    if (
        not isinstance(source_sha, str)
        or re.fullmatch(r"[0-9a-f]{40}", source_sha) is None
        or (expected_source_sha is not None and source_sha != expected_source_sha)
        or any(document.get("source_sha") != source_sha for document in documents.values())
    ):
        return {"status": "FAILED", "stage": "source_identity"}

    checks = {
        "00-final-evidence-manifest.json": _fields_match(
            documents["00-final-evidence-manifest.json"],
            clean_tree=True,
            reviewed=True,
            full_ci_conclusion="success",
            full_ci_sha=source_sha,
        ),
        "02-captured-listing.json": _fields_match(
            documents["02-captured-listing.json"],
            full_listing_ready=True,
            failures_total=0,
            past_end=0,
            undecoded=0,
            no_handler=0,
            faults=0,
            too_many_paths=0,
            depth_limited=0,
        ),
        "03-captured-installation.json": _fields_match(
            documents["03-captured-installation.json"],
            built_target=True,
            prepared_session=True,
            probe_evidence=True,
        ),
        "04-payload-codec.json": _fields_match(
            documents["04-payload-codec.json"],
            payload_match=True,
            codec_match=True,
            fresh_seed=True,
            origin="Page",
            stage="Orchestrator",
            wire="Raw",
        ),
        "05-safari-clean-frame.json": _fields_match(
            documents["05-safari-clean-frame.json"],
            inline=True,
            headless_provenance=True,
            schema_valid=True,
        ),
        "05-safari-profile-preflight.json": _fields_match(
            documents["05-safari-profile-preflight.json"],
            has_jsd_clean_frame=True,
            packaged_profile_digest_matches=True,
            native_only=True,
        ),
        "06-first-post-loopback.json": _fields_match(
            documents["06-first-post-loopback.json"],
            request_count=1,
            retry_count=0,
            origin="Page",
            stage="Orchestrator",
            wire="Raw",
            content_type="application/octet-stream",
            content_length_matches=True,
            body_digest_matches=True,
            response_decode_match=True,
        ),
        "07-acceptance-offline.json": _fields_match(
            documents["07-acceptance-offline.json"],
            stale_cookie_rejected=True,
            missing_freshness_rejected=True,
            wrong_wire_encoding_rejected=True,
            absent_negative_control_rejected=True,
            all_predicates=True,
        ),
    }
    for name, passed in checks.items():
        if not passed:
            return _offline_failure(name)

    prefix = documents["01-captured-prefix.json"]
    matched = prefix.get("matched")
    total = prefix.get("total")
    if not (
        _fields_match(
            prefix,
            prefix_status="full_match",
            differential_verdict="MATCH",
            fallback=False,
            continuous=False,
        )
        and type(matched) is int
        and type(total) is int
        and matched == total
        and total > 0
    ):
        return _offline_failure("01-captured-prefix.json")

    loopback = documents["06-first-post-loopback.json"]
    response_status = loopback.get("response_status")
    if type(response_status) is not int or not 200 <= response_status < 300:
        return _offline_failure("06-first-post-loopback.json")

    clean = documents["05-safari-clean-frame.json"]
    packaged = documents["05-safari-profile-preflight.json"]
    profile_digest = clean.get("profile_digest")
    if (
        not isinstance(profile_digest, str)
        or re.fullmatch(r"[0-9a-f]{64}", profile_digest) is None
        or packaged.get("profile_digest") != profile_digest
    ):
        return _offline_failure("05-safari-profile-preflight.json")

    return {
        "status": "PASS",
        "source_sha": source_sha,
        "artifacts_total": len(documents),
    }


async def _negative_control(
    control: Any, target: str, timeout: int,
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
        response = await asyncio.wait_for(control_get(target), timeout)
        accepted = _accepted_response(response, target)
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
    if accepted:
        return {
            "status": "FAILED",
            "category": "negative_control_accepted",
            "stage": "negative_control",
            "negative_control": "FAIL",
        }
    return {"negative_control": "PASS"}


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
    try:
        _validate_fixed_profile(profile)
    except Exception:
        return _profile_preflight_failure()

    native = _native

    async def _solve() -> dict[str, Any]:
        # Construct browser
        try:
            browser = native.Browser.from_json(dict(profile), None, dict(answers))
        except Exception as exc:
            return _failure(exc)
        try:
            has_clean_frame = browser.has_jsd_clean_frame()
        except Exception:
            return _profile_preflight_failure()
        if not has_clean_frame:
            return _profile_preflight_failure()

        # Solve
        evidence = _EvidenceSink()
        result: dict[str, Any] = {}
        try:
            outcome = await asyncio.wait_for(
                browser.solve(
                    TARGET_URL,
                    options=native.Options(sink=evidence, raw_sink=False),
                ),
                timeout,
            )
        except asyncio.TimeoutError:
            return {"status": "FAILED", "category": "solve_timeout"}
        except Exception as exc:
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

        control_result = await _negative_control(control, TARGET_URL, timeout)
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

    try:
        return asyncio.run(_solve())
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
    try:
        if _offline_preflight is None:
            offline = validate_offline_evidence(
                args.offline_evidence_dir,
                expected_source_sha=args.source_sha,
            )
        else:
            offline = _offline_preflight(args.offline_evidence_dir)
    except Exception:
        offline = {"status": "FAILED", "stage": "offline_evidence"}
    if offline.get("status") != "PASS":
        allowed_stages = {
            "source_identity",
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
