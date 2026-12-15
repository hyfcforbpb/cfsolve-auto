"""Evidence fixtures must be synthetic and must not retain captured credentials."""

from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
JSD = ROOT / "tests" / "fixtures" / "jsd"
TRAFFIC = ROOT / "tests" / "fixtures" / "edge-158-windows" / "capture" / "traffic.json"
REAL_CAPTURE_MARKERS = ("buytea", "cloudflareinsights.com", "challenges.cloudflare.com")


def test_jsd_evidence_is_small_explicitly_synthetic_source() -> None:
    limits = {JSD / "main.js": 8_192, JSD / "buytea-iframe.html": 2_048}
    for path, limit in limits.items():
        text = path.read_text(encoding="utf-8")
        assert len(text.encode("utf-8")) <= limit, f"{path.name} is not a minimal fixture"
        assert "SYNTHETIC_JSD_FIXTURE" in text
        assert all(marker not in text.lower() for marker in REAL_CAPTURE_MARKERS)
        assert max(map(len, text.splitlines()), default=0) <= 1_000
        assert not re.search(r"[A-Za-z0-9+/]{512,}={0,2}", text), (
            f"{path.name} contains a long encoded payload"
        )


def test_iframe_bootstrap_contains_only_fixture_values() -> None:
    text = (JSD / "buytea-iframe.html").read_text(encoding="utf-8")
    assert "r:'fixture-ray'" in text
    assert "t:'MTcwMDAwMDAwMA=='" in text
    assert "ut:'FIXTURE_UPDATE_TOKEN'" in text
    assert '"token":"REDACTED_FIXTURE"' in text
    assert text.count("REDACTED_FIXTURE") == 1
    assert "{{SECRET_" not in text


def test_traffic_retains_only_synthetic_transport_and_safe_requests() -> None:
    traffic = json.loads(TRAFFIC.read_text(encoding="utf-8"))
    assert traffic["connections"], "TLS/H2 derivation needs a connection"
    for connection in traffic["connections"]:
        assert connection["host"] == "challenge.fixture.test"
        assert connection["alpn"] == "h2"
        for field in ("clientHello", "h2Opening"):
            value = connection[field]
            assert len(value) <= 2_048, f"captured {field} is not minimal"
            assert re.fullmatch(r"[0-9a-f]+", value)
            assert len(value) % 2 == 0

    expected_sensitive_values = {
        "cf-chl": "FIXTURE_CF_CHL",
        "cookie": "fixture_session=FIXTURE_COOKIE",
        "set-cookie": "fixture_session=FIXTURE_COOKIE; Path=/; Secure",
        "authorization": "Bearer FIXTURE_TOKEN",
        "proxy-authorization": "Basic FIXTURE_CREDENTIAL",
        "token": "FIXTURE_TOKEN",
        "x-api-key": "FIXTURE_API_KEY",
        "x-auth-token": "FIXTURE_AUTH_TOKEN",
        "x-csrf-token": "FIXTURE_CSRF_TOKEN",
    }
    seen_sensitive_headers = set()
    for request in traffic["requests"]:
        urls = [request["url"]]
        for name, value in request["headers"]:
            if name in expected_sensitive_values:
                assert value == expected_sensitive_values[name]
                seen_sensitive_headers.add(name)
            if name in {"origin", "referer"}:
                urls.append(value)
            if name not in {"user-agent", "sec-ch-ua"}:
                assert not re.search(r"[A-Za-z0-9_-]{96,}", value), (
                    f"possible captured credential in {name}"
                )
        for value in urls:
            parsed = urlsplit(value)
            assert parsed.scheme == "https"
            assert parsed.hostname == "challenge.fixture.test"
            assert parsed.username is None and parsed.password is None
            assert not parsed.query and not parsed.fragment
            assert not re.search(r"[A-Za-z0-9_-]{48,}", parsed.path), (
                "possible captured token in URL path"
            )

    assert {"cf-chl", "cookie"} <= seen_sensitive_headers
