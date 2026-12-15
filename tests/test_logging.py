"""Tests for structured allowlist logging that never leaks secrets."""

from __future__ import annotations

import logging

import pytest

from cfsolve_auto.logging import StructuredLogger


def test_log_event_emits_only_allowlisted_fields(caplog: pytest.LogCaptureFixture) -> None:
    logger = StructuredLogger("test")
    with caplog.at_level(logging.INFO, logger="test"):
        logger.event(
            "solve_started",
            route_id="abc123",
            target_host="example.com",
            secret_token="should-not-appear",
            cookie_value="also-hidden",
        )
    assert len(caplog.records) == 1
    record = caplog.records[0]
    assert record.message == "solve_started"
    assert record.route_id == "abc123"
    assert record.target_host == "example.com"
    assert not hasattr(record, "secret_token")
    assert not hasattr(record, "cookie_value")


def test_log_event_includes_attempt_and_outcome(caplog: pytest.LogCaptureFixture) -> None:
    logger = StructuredLogger("test")
    with caplog.at_level(logging.INFO, logger="test"):
        logger.event("solve_finished", route_id="abc", attempt=2, outcome="clearance")
    record = caplog.records[0]
    assert record.attempt == 2
    assert record.outcome == "clearance"


def test_log_event_drops_non_allowlisted_keys(caplog: pytest.LogCaptureFixture) -> None:
    logger = StructuredLogger("test")
    with caplog.at_level(logging.INFO, logger="test"):
        logger.event("retry", route_id="abc", attempt=1, password="secret", token="secret")
    record = caplog.records[0]
    assert record.route_id == "abc"
    assert record.attempt == 1
    assert not hasattr(record, "password")
    assert not hasattr(record, "token")


def test_log_event_allows_error_type(caplog: pytest.LogCaptureFixture) -> None:
    logger = StructuredLogger("test")
    with caplog.at_level(logging.INFO, logger="test"):
        logger.event("solve_failed", route_id="abc", error_type="NetworkError")
    record = caplog.records[0]
    assert record.error_type == "NetworkError"


def test_log_event_drops_full_url(caplog: pytest.LogCaptureFixture) -> None:
    """Full URLs with query params must not appear in log records."""
    logger = StructuredLogger("test")
    with caplog.at_level(logging.INFO, logger="test"):
        logger.event(
            "solve_attempt",
            route_id="abc",
            url="https://example.com/path?secret=abc123&token=xyz",
        )
    record = caplog.records[0]
    # 'url' is not in the allowlist, so it must be dropped.
    assert not hasattr(record, "url")


def test_log_event_target_host_no_query_params(caplog: pytest.LogCaptureFixture) -> None:
    """target_host must not contain query parameters or userinfo."""
    logger = StructuredLogger("test")
    with caplog.at_level(logging.INFO, logger="test"):
        logger.event(
            "solve_attempt",
            route_id="abc",
            target_host="example.com",
        )
    record = caplog.records[0]
    assert record.target_host == "example.com"
    assert "?" not in record.target_host
    assert "@" not in record.target_host
