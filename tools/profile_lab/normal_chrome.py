"""Fail-closed GitHub Actions entrypoint for a normal-Chrome candidate.

Nothing in this module starts a browser or performs network I/O until the CLI's
explicit ``--execute`` flag reaches :func:`run_candidate`.  Chrome itself is
started with ``subprocess``; the headed clean-frame is collected through a local
HTML page and loopback POST without CDP.  Raw recordings, browser profiles and CA
material stay in a temporary workspace and are removed before candidate export.
"""

from __future__ import annotations

import argparse
import asyncio
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from collections.abc import Mapping
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

from tools.profile_lab.jsd_clean_frame import COLLECTOR, validate_clean_frame
from tools.profile_lab.native_capture import NativeCapture, NativeCapabilityStatus


TURNSTILE_URL = "https://challenge.buytea.xyz/resources/turnstile"
CHALLENGE_PAGE_URL = "https://challenge.buytea.xyz/resources/js-protected"
CAPTURE_HOST = "challenge.buytea.xyz"
BASE_PROFILE = "chrome-149-linux"
AUDIT_PROBE = "2"
ENVIRONMENT_AUDIT_GROUPS = "_d519ada7d0702fb9350985af"
CANDIDATE_FILENAMES = {
    "profile.json",
    "turnstile-answers.json",
    "challenge-page-answers.json",
    "clean-frame.json",
    "evidence.json",
}
PROFILE_NOTE = (
    "BuyTea experimental normal-Chrome candidate: headed (not headless); "
    "loopback HTML-page clean-frame without CDP; navigator.webdriver=false; "
    "not a production or stable identity."
)


class NormalChromeError(RuntimeError):
    """A public, deliberately detail-free capture or acceptance failure."""


def chrome_arguments(
    executable: str,
    *,
    user_data_dir: Path,
    target: str,
    proxy_address: str | None = None,
    log_path: Path | None = None,
) -> list[str]:
    """Build normal headed Chrome arguments, never automation/headless flags."""
    arguments = [
        executable,
        f"--user-data-dir={user_data_dir}",
        "--no-first-run",
        "--no-default-browser-check",
        # Required only on the isolated maintenance capture runner (notably
        # Windows E:-drive ACLs); this is not a production browser parameter.
        "--no-sandbox",
    ]
    if proxy_address is not None:
        arguments.extend(
            [
                f"--proxy-server=http://{proxy_address}",
                # The recording proxy uses a temporary CA.  It and every raw
                # session are deleted before any candidate is emitted.
                "--ignore-certificate-errors",
            ]
        )
    if log_path is not None:
        arguments.append("--enable-logging=stderr")
    arguments.append(target)
    return arguments


def require_clean_donor(answers: Mapping[str, Any]) -> None:
    """Mirror the native probe-2 donor gate before answers can be combined."""
    try:
        groups = answers["probes"][AUDIT_PROBE]["fields"][ENVIRONMENT_AUDIT_GROUPS]  # type: ignore[index]
        true_fields = groups["T"]
        false_fields = groups["F"]
        if not isinstance(true_fields, list) or not isinstance(false_fields, list):
            raise TypeError("environment audit groups must be arrays")
        true = "n.webdriver" in true_fields
        false = "n.webdriver" in false_fields
    except (KeyError, IndexError, TypeError):
        raise NormalChromeError(
            "Capture donor lacks explicit navigator.webdriver=false evidence"
        ) from None
    if true:
        raise NormalChromeError("Capture donor reports navigator.webdriver=true")
    if not false:
        raise NormalChromeError(
            "Capture donor lacks explicit navigator.webdriver=false evidence"
        )


def require_clean_frame(profile: dict[str, Any]) -> dict[str, Any]:
    """Require both the existing safe collector shape and explicit false."""
    validation = validate_clean_frame(profile)
    webdriver = profile["properties"].get("n.webdriver")
    if (
        not isinstance(webdriver, dict)
        or set(webdriver) != {"boolean"}
        or type(webdriver["boolean"]) is not bool
        or webdriver["boolean"] is not False
    ):
        raise NormalChromeError(
            "Headed clean-frame lacks explicit navigator.webdriver=false evidence"
        )
    return validation


def transport_identity(profile: Mapping[str, Any]) -> dict[str, Any]:
    """Return stable identity fields; connection and target details stay per-capture."""
    transport = profile.get("transport")
    if not isinstance(transport, Mapping):
        raise NormalChromeError("Capture donor has no transport identity")
    return {key: transport.get(key) for key in ("profile", "platform", "headers")}


def compose_candidate_profile(
    turnstile_profile: Mapping[str, Any],
    challenge_profile: Mapping[str, Any],
    turnstile_answers: Mapping[str, Any],
    challenge_answers: Mapping[str, Any],
    clean_frame: dict[str, Any],
) -> dict[str, Any]:
    """Combine two matching donors with an inline headed clean-frame."""
    require_clean_donor(turnstile_answers)
    require_clean_donor(challenge_answers)
    require_clean_frame(clean_frame)
    turnstile_identity = transport_identity(turnstile_profile)
    challenge_identity = transport_identity(challenge_profile)
    differences = [
        key
        for key in ("profile", "platform", "headers")
        if turnstile_identity.get(key) != challenge_identity.get(key)
    ]
    if turnstile_profile.get("engine") != challenge_profile.get("engine"):
        differences.insert(0, "engine")
    if differences:
        raise NormalChromeError(
            "Capture donors have mismatched engine or transport: " + ", ".join(differences)
        )
    profile = copy.deepcopy(dict(turnstile_profile))
    profile["answers"] = "turnstile-answers.json"
    profile["challenge_page_answers"] = "challenge-page-answers.json"
    profile["jsd_clean_frame"] = copy.deepcopy(clean_frame)
    profile["jsd_profile_note"] = PROFILE_NOTE
    return profile


def compose_turnstile_candidate_profile(
    turnstile_profile: Mapping[str, Any],
    turnstile_answers: Mapping[str, Any],
) -> dict[str, Any]:
    """Build a Turnstile-only candidate without unused answers or a clean-frame."""
    require_clean_donor(turnstile_answers)
    profile = copy.deepcopy(dict(turnstile_profile))
    profile["answers"] = "turnstile-answers.json"
    for unused in ("challenge_page_answers", "jsd_clean_frame", "jsd_profile_note"):
        profile.pop(unused, None)
    return profile


def compose_challenge_candidate_profile(
    challenge_profile: Mapping[str, Any],
    challenge_answers: Mapping[str, Any],
    clean_frame: dict[str, Any],
) -> dict[str, Any]:
    """Build a ChallengePage-only candidate without Turnstile answers."""
    require_clean_donor(challenge_answers)
    require_clean_frame(clean_frame)
    profile = copy.deepcopy(dict(challenge_profile))
    profile.pop("answers", None)
    profile["challenge_page_answers"] = "challenge-page-answers.json"
    profile["jsd_clean_frame"] = copy.deepcopy(clean_frame)
    profile["jsd_profile_note"] = PROFILE_NOTE
    return profile


def candidate_filenames(protocol: str) -> set[str]:
    """Return the exact export allowlist for one protocol matrix leg."""
    if protocol == "both":
        return set(CANDIDATE_FILENAMES)
    if protocol == "turnstile":
        return {"profile.json", "turnstile-answers.json", "evidence.json"}
    if protocol == "challenge_page":
        return {
            "profile.json",
            "challenge-page-answers.json",
            "clean-frame.json",
            "evidence.json",
        }
    raise NormalChromeError("Unknown capture protocol")


def _find_chrome(configured: str | None) -> str:
    if configured is not None:
        path = Path(configured).expanduser()
        if path.is_file():
            return str(path)
        discovered = shutil.which(configured)
        if discovered:
            return discovered
        raise NormalChromeError("Configured normal Chrome executable is unavailable")
    discovered = shutil.which("chrome") or shutil.which("google-chrome")
    if discovered:
        return discovered
    roots = [
        os.environ.get("PROGRAMFILES"),
        os.environ.get("PROGRAMFILES(X86)"),
        os.environ.get("LOCALAPPDATA"),
    ]
    for root in roots:
        if not root:
            continue
        candidate = Path(root) / "Google" / "Chrome" / "Application" / "chrome.exe"
        if candidate.is_file():
            return str(candidate)
    raise NormalChromeError("Normal Google Chrome is unavailable")


async def _stop_process(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is None:
        process.terminate()
    try:
        await asyncio.to_thread(process.wait, timeout=15)
    except subprocess.TimeoutExpired:
        process.kill()
        await asyncio.to_thread(process.wait, timeout=15)


def _spawn(arguments: list[str]) -> subprocess.Popen[bytes]:
    return subprocess.Popen(
        arguments,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        shell=False,
    )


def _spawn_with_log(
    arguments: list[str], log_path: Path
) -> subprocess.Popen[bytes]:
    """Direct child stderr into a raw-only file and close the parent handle."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("wb") as stderr:
        return subprocess.Popen(
            arguments,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=stderr,
            shell=False,
        )


def has_complete_probe_session(capture_dir: Path) -> bool:
    """Require at least one completed session with a plaintext probe payload."""
    for session_file in capture_dir.glob("sessions/session-*/session.json"):
        try:
            if json.loads(session_file.read_text(encoding="utf-8")).get("complete") is not True:
                continue
            capture = json.loads(session_file.with_name("capture.json").read_text(encoding="utf-8"))
            payloads = capture.get("payloads", [])
            if any(
                isinstance(item, dict)
                and isinstance(item.get("payload"), dict)
                and "1" in item["payload"]
                for item in payloads
            ):
                return True
        except (OSError, json.JSONDecodeError, AttributeError, TypeError):
            continue
    return False


def _read_json_object(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def _array_count(document: Mapping[str, Any], field: str) -> int:
    value = document.get(field)
    if isinstance(value, list):
        return len(value)
    if type(value) is int and value >= 0:
        return value
    return 0


def probe_session_summary(capture_dir: Path) -> dict[str, int | bool]:
    """Return only fixed numeric/boolean diagnostics, never raw session content."""
    session_files = tuple(capture_dir.glob("sessions/session-*/session.json"))
    max_posts = 0
    max_payloads = 0
    has_probe_payload = False
    for session_file in session_files:
        session = _read_json_object(session_file)
        capture = _read_json_object(session_file.with_name("capture.json"))
        for document in (session, capture):
            max_posts = max(max_posts, _array_count(document, "posts"))
            max_payloads = max(max_payloads, _array_count(document, "payloads"))
        payloads = capture.get("payloads")
        if isinstance(payloads, list):
            has_probe_payload = has_probe_payload or any(
                isinstance(item, dict)
                and isinstance(item.get("payload"), dict)
                and "1" in item["payload"]
                for item in payloads
            )
    return {
        "sessions": len(session_files),
        "max_posts": max_posts,
        "max_payloads": max_payloads,
        "has_probe_payload": has_probe_payload,
    }


def _url_host_and_path(value: object) -> tuple[str | None, str]:
    if not isinstance(value, str):
        return None, ""
    try:
        parsed = urlsplit(value)
        return parsed.hostname, parsed.path
    except ValueError:
        return None, ""


def capture_traffic_summary(capture_dir: Path) -> dict[str, int]:
    """Reduce raw traffic and iframe URLs to fixed, non-sensitive aggregates."""
    counts = {
        "challenge_posts": 0,
        "challenge_posts_unanswered": 0,
        "site_posts": 0,
        "challenge_iframes": 0,
        "site_iframes": 0,
        "other_iframes": 0,
        "alpn_h2": 0,
        "alpn_http1": 0,
        "alpn_other": 0,
    }
    traffic = _read_json_object(capture_dir / "traffic.json")
    requests = traffic.get("requests")
    if isinstance(requests, list):
        for request in requests:
            if not isinstance(request, dict) or request.get("method") != "POST":
                continue
            host, path = _url_host_and_path(request.get("url"))
            if not (
                path.startswith("/cdn-cgi/challenge-platform/") and "/fo/" in path
            ):
                continue
            if host == "challenges.cloudflare.com":
                counts["challenge_posts"] += 1
                if request.get("answeredMs") is None:
                    counts["challenge_posts_unanswered"] += 1
            elif host == CAPTURE_HOST:
                counts["site_posts"] += 1
    for session_file in capture_dir.glob("sessions/session-*/session.json"):
        session = _read_json_object(session_file)
        host, _ = _url_host_and_path(session.get("iframeUrl"))
        category = (
            "challenge_iframes"
            if host == "challenges.cloudflare.com"
            else "site_iframes"
            if host == CAPTURE_HOST
            else "other_iframes"
        )
        counts[category] += 1
    connections = traffic.get("connections")
    if isinstance(connections, list):
        for connection in connections:
            if not isinstance(connection, dict):
                counts["alpn_other"] += 1
                continue
            alpn = connection.get("alpn")
            category = (
                "alpn_h2"
                if alpn == "h2"
                else "alpn_http1"
                if alpn == "http/1.1"
                else "alpn_other"
            )
            counts[category] += 1
    return counts


def _request_header(request: Mapping[str, Any], name: str) -> str | None:
    headers = request.get("headers")
    if not isinstance(headers, list):
        return None
    for item in headers:
        if (
            isinstance(item, (list, tuple))
            and len(item) == 2
            and isinstance(item[0], str)
            and item[0].lower() == name
            and isinstance(item[1], str)
        ):
            return item[1]
    return None


def capture_challenge_post_header_summary(capture_dir: Path) -> dict[str, int]:
    """Classify challenge POST transport metadata, never its values or body."""
    counts = {
        "encoding_gzip": 0,
        "encoding_br": 0,
        "encoding_zstd": 0,
        "encoding_deflate": 0,
        "encoding_identity": 0,
        "encoding_other": 0,
        "type_octet_stream": 0,
        "type_text_plain": 0,
        "type_form": 0,
        "type_json": 0,
        "type_other": 0,
        "max_content_length": 0,
    }
    traffic = _read_json_object(capture_dir / "traffic.json")
    requests = traffic.get("requests")
    if not isinstance(requests, list):
        return counts
    for request in requests:
        if not isinstance(request, dict) or request.get("method") != "POST":
            continue
        host, path = _url_host_and_path(request.get("url"))
        if host != "challenges.cloudflare.com" or not (
            path.startswith("/cdn-cgi/challenge-platform/") and "/fo/" in path
        ):
            continue
        encoding = (_request_header(request, "content-encoding") or "identity").lower()
        encoding_key = {
            "gzip": "encoding_gzip",
            "br": "encoding_br",
            "zstd": "encoding_zstd",
            "deflate": "encoding_deflate",
            "identity": "encoding_identity",
        }.get(encoding, "encoding_other")
        counts[encoding_key] += 1
        content_type = (_request_header(request, "content-type") or "").lower()
        type_key = (
            "type_octet_stream"
            if content_type.startswith("application/octet-stream")
            else "type_text_plain"
            if content_type.startswith("text/plain")
            else "type_form"
            if content_type.startswith("application/x-www-form-urlencoded")
            else "type_json"
            if "json" in content_type
            else "type_other"
        )
        counts[type_key] += 1
        length = _request_header(request, "content-length")
        if length is not None and length.isascii() and length.isdigit():
            counts["max_content_length"] = max(counts["max_content_length"], int(length))
    return counts


EXTRACTION_ERROR_PATTERNS = (
    ("alphabet", "custom base64 alphabet"),
    ("modulus", "RSA modulus"),
    ("seed_marker", "seed marker"),
    ("body_encoder", "XHR body encoder"),
    ("encoder_root", "could not locate encoder"),
    ("key_transform", "key transform"),
    ("initial_program", "initial VM program"),
    ("payload_template", "first payload template"),
    ("runner", "program runner"),
)


def capture_extraction_error_summary(capture_dir: Path) -> dict[str, int]:
    """Classify extraction failures by component without returning raw errors."""
    counts = {category: 0 for category, _ in EXTRACTION_ERROR_PATTERNS}
    counts["other"] = 0
    for session_file in capture_dir.glob("sessions/session-*/session.json"):
        session = _read_json_object(session_file)
        notes = session.get("notes")
        if not isinstance(notes, list):
            continue
        for note in notes:
            if not isinstance(note, str) or not note.startswith(
                "extracting the session params:"
            ):
                continue
            reason = note.removeprefix("extracting the session params:")
            for category, marker in EXTRACTION_ERROR_PATTERNS:
                if marker in reason:
                    counts[category] += 1
                    break
            else:
                counts["other"] += 1
    return counts


RUNNER_SHAPE_FIELDS = (
    "function",
    "arrow",
    "member",
    "identifier",
    "return_call",
    "new_machine",
    "args4",
    "numeric_entry",
    "array_cells",
    "declaration",
    "constructor4",
    "try_finally",
)
RUNNER_SHAPE_PATTERN = re.compile(
    r"the script installs no program runner \["
    + ",".join(rf"{field}=([0-9]+)" for field in RUNNER_SHAPE_FIELDS)
    + r"\]"
)


def capture_runner_shape_summary(capture_dir: Path) -> dict[str, int]:
    """Extract only complete, allowlisted runner diagnostics, never raw notes."""
    counts = dict.fromkeys(RUNNER_SHAPE_FIELDS, 0)
    for session_file in capture_dir.glob("sessions/session-*/session.json"):
        session = _read_json_object(session_file)
        notes = session.get("notes")
        if not isinstance(notes, list):
            continue
        for note in notes:
            if not isinstance(note, str):
                continue
            match = RUNNER_SHAPE_PATTERN.search(note)
            if match is None:
                continue
            for field, value in zip(RUNNER_SHAPE_FIELDS, match.groups(), strict=True):
                counts[field] += int(value)
    return counts


def capture_session_note_summary(capture_dir: Path) -> dict[str, int]:
    """Classify known capture failures without returning raw note text."""
    counts = {"non_utf8_posts": 0, "extraction_errors": 0, "other_notes": 0}
    for session_file in capture_dir.glob("sessions/session-*/session.json"):
        session = _read_json_object(session_file)
        notes = session.get("notes")
        if not isinstance(notes, list):
            continue
        for note in notes:
            if note == "the POST body is not UTF-8":
                counts["non_utf8_posts"] += 1
            elif isinstance(note, str) and note.startswith("extracting the session params:"):
                counts["extraction_errors"] += 1
            else:
                counts["other_notes"] += 1
    return counts


CHROME_LOG_PATTERNS = (
    ("uncaught", ("uncaught",)),
    ("reference_error", ("referenceerror", "reference error")),
    ("type_error", ("typeerror", "type error")),
    ("syntax_error", ("syntaxerror", "syntax error")),
    ("console_error", ("console.error", ":error:console")),
    ("network_error", ("network_error", "network error", "net::err_", "failed to load resource")),
    ("ssl_error", ("ssl_error", "ssl error", "err_ssl_", "err_cert_", "certificate error")),
)


def chrome_log_summary(log_path: Path) -> dict[str, int]:
    """Count fixed categories per log line without returning any raw content."""
    counts = {category: 0 for category, _ in CHROME_LOG_PATTERNS}
    try:
        with log_path.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                lowered = line.lower()
                for category, patterns in CHROME_LOG_PATTERNS:
                    if any(pattern in lowered for pattern in patterns):
                        counts[category] += 1
    except OSError:
        return {}
    return {category: count for category, count in counts.items() if count}


NETWORK_ERROR_CODE_ALLOWLIST = {
    "ERR_ABORTED",
    "ERR_BLOCKED_BY_CLIENT",
    "ERR_CERT_AUTHORITY_INVALID",
    "ERR_CERT_DATE_INVALID",
    "ERR_CONNECTION_CLOSED",
    "ERR_CONNECTION_REFUSED",
    "ERR_CONNECTION_RESET",
    "ERR_CONNECTION_TIMED_OUT",
    "ERR_DNS_TIMED_OUT",
    "ERR_EMPTY_RESPONSE",
    "ERR_FAILED",
    "ERR_HTTP2_PROTOCOL_ERROR",
    "ERR_HTTP_RESPONSE_CODE_FAILURE",
    "ERR_INVALID_HTTP_RESPONSE",
    "ERR_NAME_NOT_RESOLVED",
    "ERR_PROXY_CONNECTION_FAILED",
    "ERR_QUIC_PROTOCOL_ERROR",
    "ERR_SSL_PROTOCOL_ERROR",
    "ERR_TIMED_OUT",
    "ERR_TOO_MANY_RETRIES",
    "ERR_TUNNEL_CONNECTION_FAILED",
}


def network_error_codes(log_path: Path) -> dict[str, int]:
    """Count only known Chrome net error codes, never their surrounding text."""
    counts: dict[str, int] = {}
    try:
        with log_path.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                for code in re.findall(r"\bERR_[A-Z0-9_]+\b", line):
                    if code in NETWORK_ERROR_CODE_ALLOWLIST:
                        counts[code] = counts.get(code, 0) + 1
    except OSError:
        return {}
    return counts


def http_error_statuses(log_path: Path) -> dict[str, int]:
    """Count numeric HTTP 4xx/5xx statuses from Chrome's fixed resource message."""
    counts: dict[str, int] = {}
    try:
        with log_path.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                for status in re.findall(r"status of ([45][0-9]{2})\b", line):
                    counts[status] = counts.get(status, 0) + 1
    except OSError:
        return {}
    return counts


NETWORK_HOST_PATTERNS = (
    ("brunhild", "brunhild.challenges.cloudflare.com"),
    ("cloudflare_challenge", "challenges.cloudflare.com"),
    ("challenge_site", "challenge.buytea.xyz"),
)


def network_error_hosts(log_path: Path) -> dict[str, int]:
    """Classify failed resources by fixed known hosts, never arbitrary URLs."""
    counts: dict[str, int] = {}
    try:
        with log_path.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                lowered = line.lower()
                if "failed to load resource" not in lowered:
                    continue
                for category, host in NETWORK_HOST_PATTERNS:
                    if host in lowered:
                        counts[category] = counts.get(category, 0) + 1
                        break
                else:
                    counts["unattributed"] = counts.get("unattributed", 0) + 1
    except OSError:
        return {}
    return counts


def require_complete_probe_session(capture_dir: Path) -> None:
    if has_complete_probe_session(capture_dir):
        return
    summary = probe_session_summary(capture_dir)
    console = chrome_log_summary(capture_dir / "chrome.log")
    console_text = (
        ",".join(f"{category}:{count}" for category, count in console.items())
        if console
        else "none"
    )
    network = network_error_codes(capture_dir / "chrome.log")
    network_text = (
        ",".join(f"{code}:{count}" for code, count in network.items())
        if network
        else "none"
    )
    statuses = http_error_statuses(capture_dir / "chrome.log")
    status_text = (
        ",".join(f"{status}:{count}" for status, count in statuses.items())
        if statuses
        else "none"
    )
    hosts = network_error_hosts(capture_dir / "chrome.log")
    host_text = (
        ",".join(f"{host}:{count}" for host, count in hosts.items())
        if hosts
        else "none"
    )
    traffic = capture_traffic_summary(capture_dir)
    notes = capture_session_note_summary(capture_dir)
    post_headers = capture_challenge_post_header_summary(capture_dir)
    extraction = capture_extraction_error_summary(capture_dir)
    runner_shapes = capture_runner_shape_summary(capture_dir)
    runner_shape_text = ",".join(
        f"{field}:{count}" for field, count in runner_shapes.items()
    )
    extraction_text = ",".join(
        f"{category}:{count}" for category, count in extraction.items() if count
    ) or "none"
    encoding_text = ",".join(
        f"{key.removeprefix('encoding_')}:{value}"
        for key, value in post_headers.items()
        if key.startswith("encoding_") and value
    ) or "none"
    type_text = ",".join(
        f"{key.removeprefix('type_')}:{value}"
        for key, value in post_headers.items()
        if key.startswith("type_") and value
    ) or "none"
    raise NormalChromeError(
        "Capture has no complete probe session; "
        f"sessions={summary['sessions']} "
        f"max_posts={summary['max_posts']} "
        f"max_payloads={summary['max_payloads']} "
        f"has_probe_payload={str(summary['has_probe_payload']).lower()} "
        f"console_log={console_text} "
        f"network_codes={network_text} "
        f"http_status={status_text} "
        f"network_hosts={host_text} "
        f"traffic_posts=challenge:{traffic['challenge_posts']},"
        f"pending:{traffic['challenge_posts_unanswered']},site:{traffic['site_posts']} "
        f"iframe_hosts=challenge:{traffic['challenge_iframes']},"
        f"site:{traffic['site_iframes']},other:{traffic['other_iframes']} "
        f"alpn=h2:{traffic['alpn_h2']},http1:{traffic['alpn_http1']},"
        f"other:{traffic['alpn_other']} "
        f"session_notes=non_utf8:{notes['non_utf8_posts']},"
        f"extraction:{notes['extraction_errors']},other:{notes['other_notes']} "
        f"extraction_details={extraction_text} "
        f"runner_shapes={runner_shape_text} "
        f"post_encoding={encoding_text} post_types={type_text} "
        f"post_max_bytes={post_headers['max_content_length']}"
    )


async def capture_normal_session(
    native: Any,
    url: str,
    capture_dir: Path,
    *,
    chrome_path: str | None,
    wait_seconds: float,
) -> Path:
    """Record one URL using only normal Chrome startup, waiting and stopping."""
    executable = _find_chrome(chrome_path)
    proxy = None
    process: subprocess.Popen[bytes] | None = None
    try:
        proxy = await native.CaptureProxy.start(
            str(capture_dir),
            sites=[CAPTURE_HOST],
            base_profile=BASE_PROFILE,
        )
        arguments = chrome_arguments(
            executable,
            user_data_dir=capture_dir.with_name(capture_dir.name + "-browser-profile"),
            target=url,
            proxy_address=proxy.address,
            log_path=capture_dir / "chrome.log",
        )
        process = _spawn_with_log(arguments, capture_dir / "chrome.log")
        await asyncio.sleep(wait_seconds)
        if process.poll() is not None:
            raise NormalChromeError("Normal Chrome exited before the capture wait completed")
    finally:
        try:
            if process is not None:
                await _stop_process(process)
        finally:
            if proxy is not None:
                await proxy.stop()
    require_complete_probe_session(capture_dir)
    return capture_dir


async def capture_complete_with_retry(
    native: Any,
    url: str,
    capture_dir: Path,
    *,
    chrome_path: str | None,
    wait_seconds: float,
    attempts: int = 2,
) -> Path:
    """Retry only an incomplete capture, never a native challenge rejection."""
    if attempts < 1:
        raise ValueError("attempts must be positive")
    for attempt in range(attempts):
        output = capture_dir.with_name(f"{capture_dir.name}-attempt-{attempt + 1}")
        try:
            return await capture_normal_session(
                native,
                url,
                output,
                chrome_path=chrome_path,
                wait_seconds=wait_seconds,
            )
        except NormalChromeError as error:
            if "complete probe session" not in str(error):
                raise
            if attempt + 1 >= attempts:
                raise
            await asyncio.sleep(10.0)
    raise AssertionError("bounded capture loop is unreachable")


def clean_frame_document(port: int) -> str:
    """Build the loopback HTML page that POSTs only to the selected port."""
    script = f"""(async () => {{
      const captured = ({COLLECTOR})();
      await fetch('http://127.0.0.1:{port}/capture', {{
        method: 'POST',
        headers: {{'Content-Type': 'text/plain;charset=UTF-8'}},
        body: JSON.stringify(captured)
      }});
    }})().catch(() => {{ document.body.textContent = 'capture-failed'; }});"""
    return f"<html><body><script>{script}</script></body></html>"


def clean_frame_url(port: int) -> str:
    return f"http://127.0.0.1:{port}/"


class _LoopbackServer(ThreadingHTTPServer):
    captured: dict[str, Any] | None = None


class _LoopbackHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - stdlib handler API
        if self.path != "/":
            self.send_error(404)
            return
        port = self.server.server_address[1]
        body = clean_frame_document(port).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802 - stdlib handler API
        if self.path != "/capture":
            self.send_error(404)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.send_error(400)
            return
        if length <= 0 or length > 2 * 1024 * 1024:
            self.send_error(413)
            return
        try:
            captured = json.loads(self.rfile.read(length))
            if not isinstance(captured, dict):
                raise ValueError("capture must be an object")
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError):
            self.send_error(400)
            return
        self.server.captured = captured  # type: ignore[attr-defined]
        self.send_response(204)
        self.end_headers()

    def log_message(self, _format: str, *args: object) -> None:
        return


async def receive_clean_frame(server: _LoopbackServer) -> dict[str, Any]:
    """Keep serving the HTML page until its later POST supplies the profile."""
    while server.captured is None:
        await asyncio.to_thread(server.handle_request)
    return server.captured


async def capture_clean_frame(
    chrome_path: str | None,
    raw_dir: Path,
) -> dict[str, Any]:
    """Collect a headed clean-frame through a loopback HTML page and POST."""
    executable = _find_chrome(chrome_path)
    raw_dir.mkdir(parents=True, exist_ok=True)
    server = _LoopbackServer(("127.0.0.1", 0), _LoopbackHandler)
    port = server.server_address[1]
    process = None
    try:
        arguments = chrome_arguments(
            executable,
            user_data_dir=raw_dir / "clean-frame-browser-profile",
            target=clean_frame_url(port),
        )
        process = _spawn(arguments)
        captured = await asyncio.wait_for(receive_clean_frame(server), timeout=60)
        if captured is None:
            raise NormalChromeError("Loopback clean-frame collector returned no profile")
        if captured.get("evidence", {}).get("cookieValueRead") is not False:
            raise NormalChromeError("Clean-frame collector cookie policy failed")
        profile = captured["profile"]
        require_clean_frame(profile)
        return profile
    except TimeoutError:
        raise NormalChromeError("Loopback clean-frame collection timed out") from None
    finally:
        server.server_close()
        if process is not None:
            await _stop_process(process)


async def _turnstile_acceptance(
    native: Any,
    profile: Mapping[str, Any],
    turnstile_answers: Mapping[str, Any],
    challenge_answers: Mapping[str, Any] | None,
    timeout: float,
) -> None:
    candidate = native.Browser.from_json(
        dict(profile),
        dict(turnstile_answers),
        dict(challenge_answers) if challenge_answers is not None else None,
    )
    token = await asyncio.wait_for(
        candidate.solve_turnstile(TURNSTILE_URL, options=native.Options()), timeout
    )
    if not isinstance(token, str) or not token.strip():
        raise NormalChromeError("Turnstile native acceptance returned an empty token")

    control = native.Browser.from_json(dict(profile), None, None)
    try:
        await asyncio.wait_for(
            control.solve_turnstile(TURNSTILE_URL, options=native.Options()), timeout
        )
    except Exception:
        return
    raise NormalChromeError("Turnstile fresh no-answers negative control succeeded")


async def _challenge_acceptance(
    native: Any,
    profile: Mapping[str, Any],
    turnstile_answers: Mapping[str, Any] | None,
    challenge_answers: Mapping[str, Any],
    timeout: float,
) -> None:
    candidate = native.Browser.from_json(
        dict(profile),
        dict(turnstile_answers) if turnstile_answers is not None else None,
        dict(challenge_answers),
    )
    outcome = await asyncio.wait_for(
        candidate.solve(CHALLENGE_PAGE_URL, options=native.Options()), timeout
    )
    clearance = outcome.clearance if outcome.is_cleared else None
    value = getattr(clearance, "clearance", None)
    if clearance is None or not isinstance(value, str) or not value.strip():
        raise NormalChromeError("ChallengePage native acceptance returned no clearance")
    response = await asyncio.wait_for(
        candidate.get_cleared(CHALLENGE_PAGE_URL, clearance), timeout
    )
    html = response.text()
    if (
        response.status != 200
        or not html.strip()
        or not NativeCapture._accepted_page(html)
        or not NativeCapture._same_origin(CHALLENGE_PAGE_URL, response.url)
    ):
        raise NormalChromeError("ChallengePage get_cleared did not return a normal HTTP 200 page")

    control = native.Browser.from_json(dict(profile), None, None)
    try:
        negative = await asyncio.wait_for(
            control.solve(CHALLENGE_PAGE_URL, options=native.Options()), timeout
        )
    except Exception:
        return
    negative_token = getattr(negative, "token", None)
    if (
        negative.is_cleared
        or negative.clearance is not None
        or (isinstance(negative_token, str) and bool(negative_token.strip()))
    ):
        raise NormalChromeError("ChallengePage fresh no-answers negative control succeeded")


SAFE_NATIVE_ERROR_CATEGORIES = {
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
}


def safe_native_error_category(error: Exception) -> str:
    """Return only an allowlisted type name; never inspect the native message."""
    category = type(error).__name__
    return category if category in SAFE_NATIVE_ERROR_CATEGORIES else "NativeError"


async def validate_native_candidate(
    native: Any,
    profile: Mapping[str, Any],
    turnstile_answers: Mapping[str, Any] | None,
    challenge_answers: Mapping[str, Any] | None,
    *,
    timeout: float,
    protocol: str = "both",
) -> dict[str, Any]:
    """Run only the selected native acceptances and fresh negative controls."""
    if protocol not in {"both", "turnstile", "challenge_page"}:
        raise NormalChromeError("Unknown capture protocol")
    evidence: dict[str, Any] = {}
    active_protocol = "turnstile" if protocol in {"both", "turnstile"} else "challenge_page"
    try:
        if protocol in {"both", "turnstile"}:
            if turnstile_answers is None:
                raise NormalChromeError("Turnstile answers are required")
            await _turnstile_acceptance(
                native, profile, turnstile_answers, challenge_answers, timeout
            )
            evidence["turnstile"] = {
                "native_acceptance": "PASS",
                "token_nonempty": True,
                "negative_control": "PASS",
            }
        if protocol in {"both", "challenge_page"}:
            active_protocol = "challenge_page"
            if challenge_answers is None:
                raise NormalChromeError("ChallengePage answers are required")
            await _challenge_acceptance(
                native, profile, turnstile_answers, challenge_answers, timeout
            )
            evidence["challenge_page"] = {
                "native_acceptance": "PASS",
                "clearance_nonempty": True,
                "get_cleared_status": 200,
                "normal_page_nonempty": True,
                "challenge_markers_absent": True,
                "negative_control": "PASS",
            }
    except NormalChromeError as error:
        # These messages originate only from our fixed acceptance checks.
        raise NormalChromeError(f"{active_protocol}: {error}") from None
    except Exception as error:
        category = safe_native_error_category(error)
        raise NormalChromeError(f"{active_protocol}: {category}") from None
    return evidence


def _generate(capture_dir: Path) -> tuple[Mapping[str, Any], Mapping[str, Any]]:
    result = NativeCapture.generate_profile(capture_dir, base_profile=BASE_PROFILE)
    if (
        result.status is not NativeCapabilityStatus.AVAILABLE
        or not isinstance(result.profile, Mapping)
        or not isinstance(result.answers, Mapping)
    ):
        raise NormalChromeError("Native profile generation failed")
    require_clean_donor(result.answers)
    return result.profile, result.answers


def _write_json(directory: Path, name: str, value: Mapping[str, Any]) -> None:
    if name not in CANDIDATE_FILENAMES or name == "evidence.json":
        raise NormalChromeError("Refusing a non-candidate artifact filename")
    text = json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False)
    (directory / name).write_text(text + "\n", encoding="utf-8")


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


async def run_candidate(
    output_dir: str | Path,
    *,
    native: Any | None = None,
    chrome_path: str | None = None,
    wait_seconds: float = 45.0,
    acceptance_timeout: float = 120.0,
    protocol: str = "both",
) -> dict[str, Any]:
    """Execute one selected capture/acceptance transaction, then export once."""
    filenames = candidate_filenames(protocol)
    output = Path(output_dir)
    if output.exists():
        raise NormalChromeError("Candidate output already exists")
    if wait_seconds <= 0 or acceptance_timeout <= 0:
        raise NormalChromeError("Capture and acceptance timeouts must be positive")
    if native is None:
        import cfsolve_auto_native as native_module

        native = native_module
    if not getattr(native, "_NATIVE_AVAILABLE", True):
        raise NormalChromeError("Native extension is unavailable")

    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".normal-chrome-", dir=output.parent) as temporary:
        workspace = Path(temporary)
        raw = workspace / "raw"
        raw.mkdir()
        staging = workspace / "candidate"
        staging.mkdir()
        stage = "turnstile_capture" if protocol == "turnstile" else "challenge_page_capture"
        turnstile_dir = None
        challenge_dir = None
        turnstile_profile = None
        challenge_profile = None
        turnstile_answers = None
        challenge_answers = None
        frame = None
        try:
            if protocol in {"both", "turnstile"}:
                stage = "turnstile_capture"
                turnstile_dir = await capture_complete_with_retry(
                    native,
                    TURNSTILE_URL,
                    raw / "turnstile",
                    chrome_path=chrome_path,
                    wait_seconds=wait_seconds,
                )
            if protocol in {"both", "challenge_page"}:
                stage = "challenge_page_capture"
                challenge_dir = await capture_complete_with_retry(
                    native,
                    CHALLENGE_PAGE_URL,
                    raw / "challenge-page",
                    chrome_path=chrome_path,
                    wait_seconds=wait_seconds,
                )
            if protocol in {"both", "challenge_page"}:
                stage = "clean_frame_capture"
                frame = await capture_clean_frame(chrome_path, raw / "clean-frame")

            stage = "profile_generation"
            if turnstile_dir is not None:
                turnstile_profile, turnstile_answers = _generate(turnstile_dir)
            if challenge_dir is not None:
                challenge_profile, challenge_answers = _generate(challenge_dir)
            stage = "candidate_composition"
            if protocol == "both":
                profile = compose_candidate_profile(
                    turnstile_profile,
                    challenge_profile,
                    turnstile_answers,
                    challenge_answers,
                    frame,
                )
            elif protocol == "turnstile":
                profile = compose_turnstile_candidate_profile(
                    turnstile_profile, turnstile_answers
                )
            else:
                profile = compose_challenge_candidate_profile(
                    challenge_profile, challenge_answers, frame
                )
            stage = "native_acceptance"
            acceptance = await validate_native_candidate(
                native,
                profile,
                turnstile_answers,
                challenge_answers,
                timeout=acceptance_timeout,
                protocol=protocol,
            )
            stage = "candidate_export"
            _write_json(staging, "profile.json", profile)
            if turnstile_answers is not None:
                _write_json(staging, "turnstile-answers.json", turnstile_answers)
            if challenge_answers is not None:
                _write_json(staging, "challenge-page-answers.json", challenge_answers)
            if frame is not None:
                _write_json(staging, "clean-frame.json", frame)

            # No candidate crosses this boundary until raw sessions, response
            # bodies, isolated browser profiles and CA keys are actually gone.
            stage = "raw_cleanup"
            shutil.rmtree(raw)
            if raw.exists():
                raise NormalChromeError("Raw capture cleanup failed")
            evidence = {
                "schema": "normal-chrome-candidate-evidence/v1",
                "protocol": protocol,
                "mode": "headed (not headless)",
                "acceptance": acceptance,
                "raw_capture_cleaned": True,
                "raw_artifacts_emitted": False,
                "promotion": "not requested; experimental candidate only",
                "sha256": {
                    name: _digest(staging / name)
                    for name in sorted(filenames - {"evidence.json"})
                },
            }
            if frame is not None:
                evidence["clean_frame"] = {
                    "transport": "loopback HTML page; no CDP",
                    "webdriver": False,
                    "validation": require_clean_frame(frame),
                }
            evidence_text = json.dumps(
                evidence, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False
            )
            (staging / "evidence.json").write_text(evidence_text + "\n", encoding="utf-8")
            if {path.name for path in staging.iterdir()} != filenames:
                raise NormalChromeError("Candidate artifact allowlist failed")
            staging.replace(output)
            return evidence
        except NormalChromeError as error:
            message = str(error)
            if message.startswith(stage + ":"):
                raise
            raise NormalChromeError(f"{stage}: {message}") from None
        except Exception:
            raise NormalChromeError(f"{stage}: Normal-Chrome candidate capture failed") from None


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--execute",
        action="store_true",
        required=True,
        help="explicitly authorize real browser and network execution",
    )
    parser.add_argument("--output", type=Path, default=Path("chrome-clean-candidate"))
    parser.add_argument(
        "--protocol",
        choices=("both", "turnstile", "challenge_page"),
        default="both",
        help="capture/validate both protocols or only one independent matrix leg",
    )
    parser.add_argument("--chrome", help="path to an installed normal Google Chrome")
    parser.add_argument("--wait-seconds", type=float, default=45.0)
    parser.add_argument("--acceptance-timeout", type=float, default=120.0)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        asyncio.run(
            run_candidate(
                args.output,
                chrome_path=args.chrome,
                wait_seconds=args.wait_seconds,
                acceptance_timeout=args.acceptance_timeout,
                protocol=args.protocol,
            )
        )
    except NormalChromeError as error:
        reason = str(error)
    except Exception:
        reason = "Normal-Chrome capture, acceptance, or negative control failed; no candidate was emitted."
    if 'reason' in locals():
        print(json.dumps({"status": "FAILED", "reason": reason}, sort_keys=True))
        return 1
    summary = {
        "status": "PASS",
        "candidate": str(args.output),
        "protocol": args.protocol,
        "mode": "headed (not headless)",
        "webdriver": False,
        "negative_controls": "PASS",
        "raw_artifacts_emitted": False,
    }
    if args.protocol in {"both", "turnstile"}:
        summary["turnstile"] = "PASS"
    if args.protocol in {"both", "challenge_page"}:
        summary["challenge_page"] = "PASS"
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
