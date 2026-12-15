"""Structured allowlist logging for the solver runtime.

Only explicitly allowlisted fields are attached to log records. Secret
material (tokens, cookies, passwords, proxy credentials) is silently dropped.
"""

from __future__ import annotations

import logging
from typing import Any

_ALLOWLIST = {
    "route_id",
    "target_host",
    "attempt",
    "outcome",
    "error_type",
    "operation",
    "profile_content_hash",
    "user_agent",
}


class StructuredLogger:
    """A logger that attaches only allowlisted fields to records."""

    def __init__(self, name: str) -> None:
        self._logger = logging.getLogger(name)

    def event(self, message: str, **fields: Any) -> None:
        """Emit an INFO-level event with allowlisted structured fields."""
        extra = {k: v for k, v in fields.items() if k in _ALLOWLIST}
        self._logger.info(message, extra=extra)
