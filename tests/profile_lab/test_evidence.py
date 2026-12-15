"""Tests for the deterministic evidence oracle."""

from __future__ import annotations

import pytest

from tools.profile_lab import EvidenceSet, OracleResult, evaluate_evidence


def _evidence(**overrides) -> EvidenceSet:
    base = dict(
        target_id="t1",
        http_status=200,
        challenge_observed=True,
        challenge_type="turnstile",
        token_accepted=True,
        cookie_accepted=True,
        negative_control_passed=False,
        observed_egress="203.0.113.10",
        expected_egress="203.0.113.10",
        accepted_http_status=200,
        accepted_body_nonempty=True,
        accepted_same_origin=True,
        expected_challenge_type="turnstile",
    )
    base.update(overrides)
    return EvidenceSet(**base)


def test_pass_with_complete_valid_evidence() -> None:
    result = evaluate_evidence(_evidence())
    assert result is OracleResult.PASS


def test_http_200_without_challenge_is_not_pass() -> None:
    result = evaluate_evidence(_evidence(challenge_observed=False))
    assert result is OracleResult.FAIL


def test_missing_token_and_cookie_is_fail() -> None:
    result = evaluate_evidence(
        _evidence(token_accepted=False, cookie_accepted=False)
    )
    assert result is OracleResult.FAIL


def test_token_only_acceptance_passes() -> None:
    result = evaluate_evidence(_evidence(cookie_accepted=False))
    assert result is OracleResult.PASS


def test_cookie_only_acceptance_passes() -> None:
    result = evaluate_evidence(_evidence(token_accepted=False))
    assert result is OracleResult.PASS


def test_negative_control_passing_is_fail() -> None:
    result = evaluate_evidence(_evidence(negative_control_passed=True))
    assert result is OracleResult.FAIL


def test_egress_mismatch_is_fail() -> None:
    result = evaluate_evidence(_evidence(observed_egress="198.51.100.1"))
    assert result is OracleResult.FAIL


def test_missing_egress_is_inconclusive() -> None:
    result = evaluate_evidence(_evidence(observed_egress=None))
    assert result is OracleResult.INCONCLUSIVE


def test_missing_accepted_http_status_is_inconclusive() -> None:
    result = evaluate_evidence(_evidence(accepted_http_status=None))
    assert result is OracleResult.INCONCLUSIVE


def test_initial_403_with_final_200_acceptance_passes() -> None:
    result = evaluate_evidence(_evidence(http_status=403, accepted_http_status=200))
    assert result is OracleResult.PASS


def test_final_redirect_empty_body_cross_origin_and_type_mismatch_fail() -> None:
    for overrides in (
        {"accepted_http_status": 302},
        {"accepted_body_nonempty": False},
        {"accepted_same_origin": False},
        {"challenge_type": "challenge"},
    ):
        assert evaluate_evidence(_evidence(**overrides)) is OracleResult.FAIL


def test_missing_expected_egress_is_inconclusive() -> None:
    """When expected_egress is None, egress cannot be verified → INCONCLUSIVE."""
    result = evaluate_evidence(_evidence(expected_egress=None))
    assert result is OracleResult.INCONCLUSIVE


def test_missing_expected_egress_never_passes() -> None:
    """Regression: expected_egress=None must never silently skip egress check."""
    result = evaluate_evidence(_evidence(expected_egress=None))
    assert result is not OracleResult.PASS


def test_result_has_no_sensitive_values() -> None:
    result = evaluate_evidence(_evidence())
    r = repr(result)
    assert "cf_clearance" not in r
    assert "token" not in r.lower()
    assert "cookie" not in r.lower()
    assert "secret" not in r.lower()


def test_evidence_set_repr_excludes_acceptance_signals() -> None:
    """EvidenceSet repr must not leak token/cookie acceptance values."""
    ev = _evidence(token_accepted=True, cookie_accepted=True)
    r = repr(ev)
    assert "token_accepted" not in r
    assert "cookie_accepted" not in r


def test_evidence_set_is_immutable() -> None:
    ev = _evidence()
    with pytest.raises(Exception):
        ev.target_id = "other"  # type: ignore[misc]


def test_oracle_result_values() -> None:
    assert OracleResult.PASS.value == "PASS"
    assert OracleResult.FAIL.value == "FAIL"
    assert OracleResult.INCONCLUSIVE.value == "INCONCLUSIVE"
