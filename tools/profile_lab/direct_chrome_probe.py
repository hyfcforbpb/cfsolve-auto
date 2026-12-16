"""GitHub-only headed Chrome direct-connection diagnostic.

Importing this module has no browser or network side effects.  Real execution
requires the CLI's explicit ``--execute`` flag.  The explicit CDP control uses
an ephemeral local debugging port and one fixed page evaluation.  The visual
mode has no debugging endpoint: it captures the X display and reduces in-memory
OCR to fixed booleans, deleting the source image before returning.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping
import http.client
import json
import math
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
from typing import Any
from urllib.parse import urlsplit


TURNSTILE_URL = "https://challenge.buytea.xyz/resources/turnstile"
CHALLENGE_PAGE_URL = "https://challenge.buytea.xyz/resources/js-protected"
TARGETS = {
    "turnstile": TURNSTILE_URL,
    "challenge_page": CHALLENGE_PAGE_URL,
}
CLEANUP_TIMEOUT = 5.0
POLL_INTERVAL = 0.1
MAX_JSON_BYTES = 1_000_000
MAX_OCR_BYTES = 1_000_000
MAX_SCREENSHOT_BYTES = 25_000_000
MAX_CDP_MESSAGES = 32
VISUAL_SUCCESS_MARKERS = (
    "success",
    "verified",
    "verification complete",
    "challenge passed",
)
VISUAL_CHALLENGE_MARKERS = (
    "just a moment",
    "checking your browser",
    "verify you are human",
    "cf-chl",
    "challenge-platform",
    "checking if the site connection is secure",
)
VISUAL_NETWORK_ERROR_MARKERS = (
    "this site can't",
    "err_",
    "access denied",
    "403",
    "429",
    "connection refused",
    "timed out",
)
HOST_CATEGORIES = frozenset(
    {"challenge_site", "cloudflare_challenge", "loopback", "other"}
)
BOOLEAN_METADATA_FIELDS = (
    "navigator_webdriver",
    "iframe_present",
    "cf_turnstile_response_nonempty",
    "challenge_markers_present",
    "normal_body_nonempty",
)
SAFE_ERROR_CATEGORIES = frozenset(
    {
        "invalid_configuration",
        "chrome_unavailable",
        "chrome_exited",
        "probe_timeout",
        "cdp_unavailable",
        "cdp_timeout",
        "visual_unavailable",
        "visual_timeout",
        "metadata_invalid",
        "cleanup_failed",
        "probe_failed",
    }
)

# This is the only page evaluation.  In particular, the response value, body
# text, markup and hostname never cross the CDP boundary: only their fixed
# boolean/category reductions do.  navigator.webdriver is deliberately not
# coerced, so a missing or non-boolean value fails validation instead of
# masquerading as false.
METADATA_EXPRESSION = r"""
(() => {
  const bodyText = document.body && typeof document.body.innerText === "string"
    ? document.body.innerText
    : "";
  const markup = document.documentElement
    ? document.documentElement.innerHTML
    : "";
  const markerText = (bodyText + "\n" + markup).toLowerCase();
  const challengeMarkers = [
    "just a moment",
    "checking your browser",
    "verify you are human",
    "cf-chl",
    "challenge-platform"
  ].some((marker) => markerText.includes(marker));
  const response = document.querySelector(
    'textarea[name="cf-turnstile-response"], input[name="cf-turnstile-response"]'
  );
  const hostname = location.hostname.toLowerCase();
  const hostCategory = hostname === "challenge.buytea.xyz"
    ? "challenge_site"
    : hostname === "challenges.cloudflare.com" ||
        hostname.endsWith(".challenges.cloudflare.com")
      ? "cloudflare_challenge"
      : hostname === "127.0.0.1" || hostname === "localhost"
        ? "loopback"
        : "other";
  return {
    navigator_webdriver: navigator.webdriver,
    iframe_present: document.querySelector("iframe") !== null,
    cf_turnstile_response_nonempty: Boolean(
      response && typeof response.value === "string" && response.value.trim().length > 0
    ),
    challenge_markers_present: challengeMarkers,
    normal_body_nonempty: !challengeMarkers && bodyText.trim().length > 0,
    host_category: hostCategory
  };
})()
"""


class DirectChromeProbeError(RuntimeError):
    """An error whose public category is always safe to print."""

    def __init__(self, category: str) -> None:
        self.category = category if category in SAFE_ERROR_CATEGORIES else "probe_failed"
        super().__init__(self.category)


def chrome_arguments(
    executable: str,
    *,
    user_data_dir: Path,
    target: str,
    debug: bool = True,
) -> list[str]:
    """Build a normal headed command; only the CDP control adds an endpoint."""
    arguments = [
        executable,
        f"--user-data-dir={user_data_dir}",
        "--no-first-run",
        "--no-default-browser-check",
        # Required only on the isolated GitHub maintenance runner. This module
        # never belongs to the production solver or its native HTTP runtime.
        "--no-sandbox",
    ]
    if debug:
        arguments.extend(
            [
                "--remote-debugging-address=127.0.0.1",
                "--remote-debugging-port=0",
            ]
        )
    arguments.append(target)
    return arguments


def _find_chrome(configured: str) -> str:
    candidate = Path(configured).expanduser()
    try:
        if candidate.is_file():
            return str(candidate)
    except OSError:
        pass
    discovered = shutil.which(configured)
    if discovered:
        return discovered
    raise DirectChromeProbeError("chrome_unavailable")


def _spawn(arguments: list[str]) -> subprocess.Popen[bytes]:
    return subprocess.Popen(
        arguments,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        shell=False,
    )


def _stop_process(process: subprocess.Popen[bytes]) -> None:
    """Reap Chrome, escalating to kill only after one bounded wait."""
    try:
        if process.poll() is None:
            process.terminate()
        try:
            process.wait(timeout=CLEANUP_TIMEOUT)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=CLEANUP_TIMEOUT)
    except Exception:
        raise DirectChromeProbeError("cleanup_failed") from None


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0 or not math.isfinite(remaining):
        raise DirectChromeProbeError("probe_timeout")
    return remaining


def _read_devtools_port(user_data_dir: Path) -> int | None:
    path = user_data_dir / "DevToolsActivePort"
    try:
        if path.stat().st_size > 4096:
            return None
        first_line = path.read_text(encoding="utf-8").splitlines()[0]
        port = int(first_line)
    except (OSError, UnicodeError, ValueError, IndexError):
        return None
    return port if 1 <= port <= 65535 else None


def _wait_for_devtools(
    user_data_dir: Path,
    process: subprocess.Popen[bytes],
    deadline: float,
) -> int:
    while True:
        if process.poll() is not None:
            raise DirectChromeProbeError("chrome_exited")
        port = _read_devtools_port(user_data_dir)
        if port is not None:
            return port
        time.sleep(min(POLL_INTERVAL, _remaining(deadline)))


def _json_list(port: int, timeout: float) -> list[Any]:
    """Read the loopback target list without consulting environment proxies."""
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        connection.request("GET", "/json/list")
        response = connection.getresponse()
        if response.status != 200:
            raise DirectChromeProbeError("cdp_unavailable")
        payload = response.read(MAX_JSON_BYTES + 1)
        if len(payload) > MAX_JSON_BYTES:
            raise DirectChromeProbeError("cdp_unavailable")
        document = json.loads(payload)
        if not isinstance(document, list):
            raise DirectChromeProbeError("cdp_unavailable")
        return document
    except DirectChromeProbeError:
        raise
    except Exception:
        raise DirectChromeProbeError("cdp_unavailable") from None
    finally:
        try:
            connection.close()
        except Exception:
            pass


def _page_websocket(targets: list[Any]) -> str | None:
    for target in targets:
        if not isinstance(target, dict) or target.get("type") != "page":
            continue
        websocket_url = target.get("webSocketDebuggerUrl")
        if not isinstance(websocket_url, str):
            continue
        try:
            parsed = urlsplit(websocket_url)
            if (
                parsed.scheme == "ws"
                and parsed.hostname in {"127.0.0.1", "localhost"}
                and parsed.username is None
                and parsed.password is None
                and parsed.path.startswith("/devtools/page/")
            ):
                return websocket_url
        except ValueError:
            continue
    return None


def _wait_for_page(
    port: int,
    process: subprocess.Popen[bytes],
    deadline: float,
) -> str:
    while True:
        if process.poll() is not None:
            raise DirectChromeProbeError("chrome_exited")
        try:
            websocket_url = _page_websocket(_json_list(port, _remaining(deadline)))
            if websocket_url is not None:
                return websocket_url
        except DirectChromeProbeError as error:
            if error.category != "cdp_unavailable":
                raise
        time.sleep(min(POLL_INTERVAL, _remaining(deadline)))


def _wait_before_evaluation(
    process: subprocess.Popen[bytes],
    deadline: float,
    wait_seconds: float,
) -> None:
    end = min(deadline, time.monotonic() + wait_seconds)
    while True:
        if process.poll() is not None:
            raise DirectChromeProbeError("chrome_exited")
        remaining = end - time.monotonic()
        if remaining <= 0:
            return
        time.sleep(min(POLL_INTERVAL, remaining, _remaining(deadline)))


def _run_visual_command(
    arguments: list[str],
    deadline: float,
    *,
    capture_stdout: bool,
) -> bytes | None:
    """Run one screenshot/OCR command with no raw output and a hard timeout."""
    try:
        completed = subprocess.run(
            arguments,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE if capture_stdout else subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            shell=False,
            check=False,
            timeout=_remaining(deadline),
        )
    except DirectChromeProbeError:
        raise
    except subprocess.TimeoutExpired:
        raise DirectChromeProbeError("visual_timeout") from None
    except Exception:
        raise DirectChromeProbeError("visual_unavailable") from None
    if completed.returncode != 0:
        raise DirectChromeProbeError("visual_unavailable")
    if capture_stdout and not isinstance(completed.stdout, bytes):
        raise DirectChromeProbeError("visual_unavailable")
    return completed.stdout if capture_stdout else None


def visual_metadata_from_ocr(ocr_text: str) -> dict[str, bool]:
    """Reduce OCR in memory to five fixed booleans, never returning its text."""
    normalized = " ".join(ocr_text.lower().replace("\u2019", "'").split())
    challenge_present = any(
        marker in normalized for marker in VISUAL_CHALLENGE_MARKERS
    )
    network_error_present = any(
        marker in normalized for marker in VISUAL_NETWORK_ERROR_MARKERS
    )
    return {
        "ocr_nonempty": bool(normalized),
        "turnstile_success_marker": any(
            marker in normalized for marker in VISUAL_SUCCESS_MARKERS
        ),
        "challenge_markers_present": challenge_present,
        "network_error_marker": network_error_present,
        "normal_text_present": (
            bool(normalized)
            and any(character.isalpha() for character in normalized)
            and not challenge_present
            and not network_error_present
        ),
    }


def _collect_visual_metadata(workspace: Path, deadline: float) -> dict[str, bool]:
    """Capture the X root window, OCR it in memory, then delete the image."""
    screenshot = workspace / "visual.png"
    try:
        _run_visual_command(
            ["import", "-window", "root", str(screenshot)],
            deadline,
            capture_stdout=False,
        )
        if (
            not screenshot.is_file()
            or screenshot.stat().st_size <= 0
            or screenshot.stat().st_size > MAX_SCREENSHOT_BYTES
        ):
            raise DirectChromeProbeError("visual_unavailable")
        ocr_bytes = _run_visual_command(
            ["tesseract", str(screenshot), "stdout"],
            deadline,
            capture_stdout=True,
        )
        if ocr_bytes is None or len(ocr_bytes) > MAX_OCR_BYTES:
            raise DirectChromeProbeError("visual_unavailable")
        return visual_metadata_from_ocr(ocr_bytes.decode("utf-8", errors="replace"))
    except DirectChromeProbeError:
        raise
    except Exception:
        raise DirectChromeProbeError("visual_unavailable") from None
    finally:
        try:
            screenshot.unlink(missing_ok=True)
        except OSError:
            raise DirectChromeProbeError("cleanup_failed") from None


def _create_websocket(websocket_url: str, timeout: float) -> Any:
    # Imported lazily so the pure-offline contract tests need no extra package.
    import websocket

    return websocket.create_connection(
        websocket_url,
        timeout=timeout,
        suppress_origin=True,
        http_no_proxy=["127.0.0.1", "localhost"],
    )


def sanitize_metadata(value: object) -> dict[str, bool | str]:
    """Copy only the six fixed fields after strict type/category validation."""
    if not isinstance(value, Mapping):
        raise DirectChromeProbeError("metadata_invalid")
    sanitized: dict[str, bool | str] = {}
    for field in BOOLEAN_METADATA_FIELDS:
        field_value = value.get(field)
        if type(field_value) is not bool:
            raise DirectChromeProbeError("metadata_invalid")
        sanitized[field] = field_value
    host_category = value.get("host_category")
    if not isinstance(host_category, str) or host_category not in HOST_CATEGORIES:
        raise DirectChromeProbeError("metadata_invalid")
    sanitized["host_category"] = host_category
    return sanitized


def _collect_metadata(websocket_url: str, timeout: float) -> dict[str, bool | str]:
    """Use raw CDP Runtime.evaluate and discard every non-allowlisted field."""
    connection: Any = None
    deadline = time.monotonic() + timeout
    try:
        connection = _create_websocket(websocket_url, timeout)
        request = {
            "id": 1,
            "method": "Runtime.evaluate",
            "params": {
                "expression": METADATA_EXPRESSION,
                "returnByValue": True,
                "awaitPromise": False,
            },
        }
        connection.send(json.dumps(request))
        for _ in range(MAX_CDP_MESSAGES):
            connection.settimeout(_remaining(deadline))
            payload = connection.recv()
            if len(payload) > MAX_JSON_BYTES:
                raise DirectChromeProbeError("cdp_unavailable")
            message = json.loads(payload)
            if not isinstance(message, dict) or message.get("id") != 1:
                continue
            if "error" in message:
                raise DirectChromeProbeError("cdp_unavailable")
            result = message.get("result")
            if not isinstance(result, Mapping) or "exceptionDetails" in result:
                raise DirectChromeProbeError("cdp_unavailable")
            evaluation = result.get("result")
            if not isinstance(evaluation, Mapping) or "value" not in evaluation:
                raise DirectChromeProbeError("cdp_unavailable")
            return sanitize_metadata(evaluation["value"])
        raise DirectChromeProbeError("cdp_timeout")
    except DirectChromeProbeError:
        raise
    except Exception:
        raise DirectChromeProbeError("cdp_unavailable") from None
    finally:
        if connection is not None:
            try:
                connection.close()
            except Exception:
                pass


def run_probe(
    *,
    chrome_path: str,
    protocol: str = "turnstile",
    observation: str = "cdp",
    timeout: float = 60.0,
    wait_seconds: float = 15.0,
) -> dict[str, Any]:
    """Run one bounded direct protocol leg and return only safe metadata."""
    if (
        protocol not in TARGETS
        or observation not in {"cdp", "visual"}
        or not isinstance(chrome_path, str)
        or not chrome_path.strip()
        or isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
        or isinstance(wait_seconds, bool)
        or not isinstance(wait_seconds, (int, float))
        or not math.isfinite(wait_seconds)
        or wait_seconds < 0
    ):
        raise DirectChromeProbeError("invalid_configuration")

    deadline = time.monotonic() + timeout
    try:
        executable = _find_chrome(chrome_path)
        with tempfile.TemporaryDirectory(prefix=".direct-chrome-probe-") as temporary:
            user_data_dir = Path(temporary) / "profile"
            process: subprocess.Popen[bytes] | None = None
            try:
                process = _spawn(
                    chrome_arguments(
                        executable,
                        user_data_dir=user_data_dir,
                        target=TARGETS[protocol],
                        debug=observation == "cdp",
                    )
                )
                websocket_url: str | None = None
                if observation == "cdp":
                    port = _wait_for_devtools(user_data_dir, process, deadline)
                    websocket_url = _wait_for_page(port, process, deadline)
                _wait_before_evaluation(process, deadline, wait_seconds)
                if observation == "cdp":
                    if websocket_url is None:
                        raise DirectChromeProbeError("cdp_unavailable")
                    metadata: dict[str, Any] = _collect_metadata(
                        websocket_url,
                        _remaining(deadline),
                    )
                else:
                    metadata = _collect_visual_metadata(
                        Path(temporary),
                        deadline,
                    )
                return {
                    "status": "OBSERVED",
                    "protocol": protocol,
                    "observation": observation,
                    "mode": "headed",
                    "transport": "direct",
                    "metadata": metadata,
                }
            finally:
                if process is not None:
                    _stop_process(process)
    except DirectChromeProbeError:
        raise
    except Exception:
        raise DirectChromeProbeError("probe_failed") from None


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--execute",
        action="store_true",
        required=True,
        help="explicitly authorize real browser and network execution",
    )
    parser.add_argument("--chrome", required=True, help="installed Chromium executable")
    parser.add_argument(
        "--protocol",
        choices=tuple(TARGETS),
        default="turnstile",
    )
    parser.add_argument(
        "--observation",
        choices=("cdp", "visual"),
        default="cdp",
        help="CDP control or interference-free visual observation",
    )
    parser.add_argument("--timeout", type=float, default=60.0)
    parser.add_argument("--wait-seconds", type=float, default=15.0)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        result = run_probe(
            chrome_path=args.chrome,
            protocol=args.protocol,
            observation=args.observation,
            timeout=args.timeout,
            wait_seconds=args.wait_seconds,
        )
    except DirectChromeProbeError as error:
        category = error.category
    except Exception:
        category = "probe_failed"
    else:
        print(json.dumps(result, sort_keys=True, allow_nan=False))
        return 0
    print(json.dumps({"status": "FAILED", "category": category}, sort_keys=True))
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
