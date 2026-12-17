"""Fixed-target native BuyTea ChallengePage canary.

Importing this module has no browser or network side effects.  Real execution
requires the CLI's explicit ``--execute`` flag.  The canary uses only the fixed
authorized target and emits only safe categories and fixed-shape integer counts.
It never emits raw exception text, URLs, names, cookies, tokens, response bodies
or artifacts.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from typing import Any

# Fixed authorized target — ChallengePage only.
TARGET_URL = "https://challenge.buytea.xyz/resources/js-protected"
PROFILE_PATH = "profiles/safari-26-ios.json"
ANSWERS_PATH = "profiles/safari-26-ios/challenge-page-answers.json"

DEFAULT_TIMEOUT = 120

# The nine exact install_shapes fields in fixed order.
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
)

# Allowlisted native error categories.
SAFE_CATEGORIES = frozenset({
    "native_unavailable",
    "profile_load_failed",
    "construction_failed",
    "solve_failed",
    "solve_timeout",
    "not_cleared",
    "clearance_empty",
    "get_cleared_failed",
    "response_redirect",
    "response_empty",
    "response_error",
    "unknown_error",
})


def parse_install_shapes(text: str | None) -> dict[str, int] | None:
    """Extract install_shapes fields from an error message.

    Only the nine exact fields in fixed order are accepted.  Unknown or
    malformed fields are silently discarded.  Returns None if no valid
    install_shapes segment is found.
    """
    if not text:
        return None

    # Look for install_shapes=... in the text
    match = re.search(r"install_shapes=([^\s]+)", text)
    if not match:
        # Maybe the entire text is the shapes string
        if ":" in text:
            candidate = text.strip()
        else:
            return None
    else:
        candidate = match.group(1)

    result: dict[str, int] = {}
    for pair in candidate.split(","):
        pair = pair.strip()
        if ":" not in pair:
            continue
        key, _, value_str = pair.partition(":")
        key = key.strip()
        value_str = value_str.strip()
        if key not in SHAPE_FIELDS:
            continue
        try:
            value = int(value_str)
        except ValueError:
            continue
        if value < 0:
            continue
        result[key] = value

    return result if result else None


def sanitize_error(raw: str) -> str:
    """Remove sensitive information from an error message.

    Returns a safe category string, never the raw exception text.
    """
    # Never return raw text — categorize instead
    raw_lower = raw.lower()
    if "timeout" in raw_lower or "timed out" in raw_lower:
        return "solve_timeout"
    if "not found" in raw_lower or "missing" in raw_lower or "key" in raw_lower:
        return "construction_failed"
    if "connect" in raw_lower or "network" in raw_lower or "refused" in raw_lower:
        return "solve_failed"
    if "clearance" in raw_lower or "cookie" in raw_lower:
        return "clearance_empty"
    return "unknown_error"


def categorize_error(exc: BaseException) -> str:
    """Map an exception to a safe, allowlisted category string."""
    type_name = type(exc).__name__
    message = str(exc).lower()

    if "timeout" in message or "timed out" in message:
        return "solve_timeout"
    if isinstance(exc, (ImportError, ModuleNotFoundError)):
        return "native_unavailable"
    if isinstance(exc, FileNotFoundError):
        return "profile_load_failed"
    if "install_shapes=" in str(exc):
        return "construction_failed"
    if "not_cleared" in message or "not cleared" in message:
        return "not_cleared"
    if isinstance(exc, (RuntimeError, ValueError)):
        return "solve_failed"
    return "unknown_error"


def format_success(
    *,
    clearance_cookies: list[dict[str, Any]],
    status_code: int,
    body_length: int,
) -> dict[str, Any]:
    """Format a successful canary result without leaking secrets."""
    return {
        "status": "CLEARED",
        "http_status": status_code,
        "body_nonempty": body_length > 0,
        "clearance_present": len(clearance_cookies) > 0,
    }


def run_canary(
    *,
    browser_class: Any,
    profile: dict[str, Any],
    answers: dict[str, Any],
    timeout: int = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Execute the canary against the fixed target.

    This function is designed to be called with a real or fake native Browser
    class.  It never prints raw exception text, URLs, cookies, tokens or body.
    """
    import asyncio

    if browser_class is None:
        return {"status": "FAILED", "category": "native_unavailable"}

    try:
        browser = browser_class.from_json(profile, None, answers)
    except Exception as exc:
        category = categorize_error(exc)
        result: dict[str, Any] = {"status": "FAILED", "category": category}
        shapes = parse_install_shapes(str(exc))
        if shapes is not None:
            result["install_shapes"] = shapes
        return result

    async def _solve() -> dict[str, Any]:
        try:
            options = type("Options", (), {"proxy": None})()
            outcome = await browser.solve(TARGET_URL, options=options)
        except Exception as exc:
            category = categorize_error(exc)
            result: dict[str, Any] = {"status": "FAILED", "category": category}
            shapes = parse_install_shapes(str(exc))
            if shapes is not None:
                result["install_shapes"] = shapes
            return result

        if not getattr(outcome, "is_cleared", False):
            return {"status": "NOT_CLEARED", "category": "not_cleared"}

        clearance = getattr(outcome, "clearance", None)
        if clearance is None:
            return {"status": "FAILED", "category": "clearance_empty"}

        cookies = getattr(clearance, "cookies", [])
        if not cookies:
            return {"status": "FAILED", "category": "clearance_empty"}

        try:
            response = await browser.get_cleared(TARGET_URL, clearance)
        except Exception as exc:
            return {"status": "FAILED", "category": categorize_error(exc)}

        status = getattr(response, "status", 0)
        if status < 200 or status >= 300:
            return {"status": "FAILED", "category": "response_redirect"}

        body = ""
        text_method = getattr(response, "text", None)
        if callable(text_method):
            body = text_method()

        if not body or not body.strip():
            return {"status": "FAILED", "category": "response_empty"}

        return format_success(
            clearance_cookies=[{"name": c.name} for c in cookies],
            status_code=status,
            body_length=len(body),
        )

    try:
        return asyncio.run(asyncio.wait_for(_solve(), timeout=timeout))
    except asyncio.TimeoutError:
        return {"status": "FAILED", "category": "solve_timeout"}
    except Exception as exc:
        return {"status": "FAILED", "category": categorize_error(exc)}


def main(argv: list[str] | None = None) -> int:
    """CLI entry point.  Without --execute, emit OBSERVED_NOT_RUN and return 2."""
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
        help=f"Timeout in seconds (default: {DEFAULT_TIMEOUT})",
    )
    args = parser.parse_args(argv)

    if not args.execute:
        print(json.dumps({"status": "OBSERVED_NOT_RUN"}))
        raise SystemExit(2)

    # Load profile and answers
    try:
        from pathlib import Path
        profile = json.loads(Path(PROFILE_PATH).read_text(encoding="utf-8"))
        answers = json.loads(Path(ANSWERS_PATH).read_text(encoding="utf-8"))
    except Exception as exc:
        result = {"status": "FAILED", "category": "profile_load_failed"}
        print(json.dumps(result))
        return 0

    # Import native Browser
    try:
        from cfsolve_auto_native._native import Browser
    except ImportError:
        result = {"status": "FAILED", "category": "native_unavailable"}
        print(json.dumps(result))
        return 0

    result = run_canary(
        browser_class=Browser,
        profile=profile,
        answers=answers,
        timeout=args.timeout,
    )
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
