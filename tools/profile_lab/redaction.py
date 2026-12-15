"""Small, explicit redaction helpers for maintenance capture boundaries."""

from __future__ import annotations

from collections.abc import Iterable

REDACTED = "[REDACTED]"


class RedactionError(Exception):
    """Raised when content cannot be shown to be free of sensitive data."""

    def __init__(self, _detail: str = "") -> None:
        super().__init__("Sensitive content could not be safely redacted")

    def __repr__(self) -> str:
        return "RedactionError()"


def redact_text(text: str, secrets: Iterable[str]) -> str:
    """Replace every non-empty registered secret, longest value first."""
    values = tuple(secrets)
    if any(not isinstance(secret, str) or not secret for secret in values):
        raise ValueError("Secrets must be non-empty strings")
    redacted = text
    for secret in sorted(values, key=len, reverse=True):
        redacted = redacted.replace(secret, REDACTED)
    return redacted


def safe_error(error: BaseException, secrets: Iterable[str]) -> str:
    """Return a sanitized error, failing closed if sensitive text remains."""
    values = tuple(secrets)
    redacted = redact_text(f"{type(error).__name__}: {error}", values)
    if any(secret in redacted for secret in values if secret):
        raise RedactionError()
    return redacted
