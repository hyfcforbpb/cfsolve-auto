"""Secret redaction tests for maintenance-only capture results."""

from __future__ import annotations

import pytest

from tools.profile_lab.redaction import RedactionError, redact_text, safe_error


def test_redact_text_replaces_all_registered_secret_occurrences() -> None:
    text = "cookie=cf-secret; token=token-secret; proxy=proxy-secret; cf-secret"
    secrets = ("cf-secret", "token-secret", "proxy-secret")

    redacted = redact_text(text, secrets)

    assert redacted == "cookie=[REDACTED]; token=[REDACTED]; proxy=[REDACTED]; [REDACTED]"
    for secret in secrets:
        assert secret not in redacted
        assert secret not in repr(redacted)


def test_redact_text_rejects_empty_secret_instead_of_corrupting_text() -> None:
    with pytest.raises(ValueError, match="non-empty"):
        redact_text("ordinary text", ("",))


def test_safe_error_uses_exception_type_and_redacts_sensitive_details() -> None:
    error = RuntimeError("browser failed with cf-secret and proxy-secret")

    message = safe_error(error, ("cf-secret", "proxy-secret"))

    assert message == "RuntimeError: browser failed with [REDACTED] and [REDACTED]"
    assert "cf-secret" not in message
    assert "proxy-secret" not in message


def test_safe_error_rejects_unredactable_sensitive_text() -> None:
    with pytest.raises(RedactionError, match="could not be safely redacted"):
        safe_error(RuntimeError("cf-secret"), ("cf-secret", "[REDACTED]"))


def test_redaction_error_repr_does_not_contain_original_sensitive_text() -> None:
    error = RedactionError("cf-secret")

    assert "cf-secret" not in repr(error)
    assert str(error) == "Sensitive content could not be safely redacted"
