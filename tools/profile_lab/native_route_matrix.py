"""One-attempt, sanitized native clearance checks for authorized BuyTea routes.

This is maintenance tooling only. It uses the production native Browser API;
no browser driver, replay package, or clearance-token substitution is involved.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from pathlib import Path

from tools.profile_lab.native_buytea_canary import categorize_error, error_stage
from tools.profile_lab.native_capture import NativeCapture

ROUTES = {
    "jsd-root": "https://challenge.buytea.xyz/",
    "turnstile": "https://challenge.buytea.xyz/resources/turnstile",
    "interstitial": "https://challenge.buytea.xyz/resources/interstitial",
    "js-protected": "https://challenge.buytea.xyz/resources/js-protected",
}


def _has_cf_clearance(clearance: object) -> bool:
    cookies = getattr(clearance, "cookies", ())
    return any(
        getattr(cookie, "name", None) == "cf_clearance"
        and isinstance(getattr(cookie, "value", None), str)
        and bool(cookie.value.strip())
        for cookie in cookies
    )


async def run_route(route: str, profile: str, timeout: int) -> dict[str, object]:
    """Execute exactly one native solve and, when cleared, one acceptance GET."""
    import cfsolve_auto_native as native

    target = ROUTES[route]
    result: dict[str, object] = {
        "route": route,
        "profile": profile,
        "attempts": 1,
        "timeout_seconds": timeout,
        "status": "FAILED",
        "stage": "construct",
        "cf_clearance": False,
        "token_only": False,
    }
    started = time.monotonic()
    try:
        browser = native.Browser.impersonate(profile)
        result["stage"] = "solve"
        outcome = await asyncio.wait_for(
            browser.solve(target, options=native.Options()), timeout=timeout
        )
        result["token_only"] = bool(outcome.is_token)
        if not outcome.is_cleared:
            result.update(status="TOKEN_ONLY" if outcome.is_token else "NOT_CLEARED")
            return result
        clearance = outcome.clearance
        result["cf_clearance"] = _has_cf_clearance(clearance)
        if not result["cf_clearance"]:
            result["stage"] = "cf_clearance"
            return result
        result["stage"] = "get_cleared"
        response = await asyncio.wait_for(
            browser.get_cleared(target, clearance), timeout=timeout
        )
        html = response.text()
        result.update(
            get_cleared_status=response.status,
            response_bytes=len(response.content),
            same_origin=NativeCapture._same_origin(target, response.url),
            nonempty=bool(html.strip()),
            challenge_markers=not NativeCapture._accepted_page(html),
        )
        accepted = (
            200 <= response.status < 300
            and result["same_origin"]
            and result["nonempty"]
            and not result["challenge_markers"]
        )
        result["status"] = "CLEARED" if accepted else "REJECTED"
        result["stage"] = "accepted" if accepted else "page_acceptance"
    except asyncio.TimeoutError:
        result.update(status="TIMEOUT", category="solve_timeout")
    except Exception as exc:
        # Native messages can contain URLs, response data, or secrets.
        result.update(category=categorize_error(exc))
        if result["stage"] == "solve":
            result["stage"] = error_stage(exc)
    finally:
        result["elapsed_ms"] = round((time.monotonic() - started) * 1000)
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--route", choices=tuple(ROUTES), required=True)
    parser.add_argument("--profile", default="edge-158-windows")
    parser.add_argument("--timeout", type=int, default=120)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if not args.execute:
        print(json.dumps({"status": "OBSERVED_NOT_RUN"}))
        return 2
    if not 1 <= args.timeout <= 180:
        print(json.dumps({"status": "FAILED", "category": "invalid_timeout"}))
        return 2
    try:
        result = asyncio.run(run_route(args.route, args.profile, args.timeout))
    except Exception as exc:
        result = {
            "route": args.route,
            "status": "FAILED",
            "stage": "native_import",
            "category": categorize_error(exc),
        }
    # The route is a fixed allowlisted key, never a runtime URL or native message.
    serialized = json.dumps(result, sort_keys=True)
    print(serialized)
    if args.output is not None:
        args.output.write_text(serialized + "\n", encoding="utf-8")
    return 0 if result.get("status") == "CLEARED" else 1


if __name__ == "__main__":
    sys.exit(main())
