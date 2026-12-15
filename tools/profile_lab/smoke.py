"""Maintenance-only browser plumbing smoke; never an acceptance oracle."""

from __future__ import annotations

import argparse
import asyncio
import json
from collections.abc import Sequence
from urllib.parse import urlsplit

from tools.profile_lab.driver import create_playwright_driver


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m profile_lab.smoke")
    parser.add_argument("--url", required=True, help="Reserved HTTPS URL for navigation")
    parser.add_argument("--executable-path", help="Optional Chromium/Edge executable")
    return parser


def _emit(result: dict[str, object]) -> None:
    print(json.dumps(result, sort_keys=True))


async def _smoke(url: str, executable_path: str | None) -> dict[str, object]:
    driver = create_playwright_driver(executable_path=executable_path)
    try:
        await driver.start()
        await driver.navigate(url)
        observation = await driver.observe()
        result = {
            "status": "PASS",
            "http_status": observation.http_status,
            "challenge_observed": observation.challenge_observed,
            "challenge_type": observation.challenge_type,
            "cookie_count": len(observation.cookies),
            "token_count": len(observation.tokens),
        }
    except Exception:
        result = {
            "status": "FAIL",
            "error": "Browser smoke failed; browser details are redacted",
        }
    try:
        await driver.close()
    except Exception:
        return {
            "status": "FAIL",
            "error": "Browser smoke failed; browser details are redacted",
        }
    return result


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if urlsplit(args.url).scheme != "https":
        _emit({"status": "FAIL", "error": "Smoke URL must use HTTPS"})
        return 2
    try:
        result = asyncio.run(_smoke(args.url, args.executable_path))
    except Exception:
        # Driver construction can fail before the async lifecycle begins.
        result = {
            "status": "FAIL",
            "error": "Browser smoke failed; browser details are redacted",
        }
    _emit(result)
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
