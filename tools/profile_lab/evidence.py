"""Deterministic evidence oracle for ProfileLab challenge-solving validation."""

from __future__ import annotations

from tools.profile_lab.models import EvidenceSet, OracleResult


def evaluate_evidence(evidence: EvidenceSet) -> OracleResult:
    """Evaluate an evidence set and return a deterministic oracle result.

    PASS requires all of:
    - A final same-origin 2xx acceptance response with a nonempty body
    - The configured challenge type was actually observed
    - At least one of token/cookie accepted
    - Negative control failed (i.e. negative_control_passed is False)
    - Observed egress matches expected egress

    INCONCLUSIVE when required evidence is missing (None values).
    FAIL otherwise.
    """
    # Missing required observations → INCONCLUSIVE
    if evidence.http_status is None:
        return OracleResult.INCONCLUSIVE
    if evidence.observed_egress is None:
        return OracleResult.INCONCLUSIVE
    if evidence.expected_egress is None:
        return OracleResult.INCONCLUSIVE
    if not evidence.token_accepted and not evidence.cookie_accepted:
        return OracleResult.FAIL
    if evidence.accepted_http_status is None:
        return OracleResult.INCONCLUSIVE

    # The independent acceptance response, not the initial challenge response,
    # must be a final same-origin 2xx document with actual content.
    if not 200 <= evidence.accepted_http_status < 300:
        return OracleResult.FAIL
    if not evidence.accepted_body_nonempty or not evidence.accepted_same_origin:
        return OracleResult.FAIL

    # Challenge and type must match the authorized target.
    if not evidence.challenge_observed:
        return OracleResult.FAIL
    if evidence.challenge_type is None:
        return OracleResult.INCONCLUSIVE
    if (
        evidence.expected_challenge_type is not None
        and evidence.challenge_type != evidence.expected_challenge_type
    ):
        return OracleResult.FAIL

    # Negative control must have failed
    if evidence.negative_control_passed:
        return OracleResult.FAIL

    # Egress must match (both are guaranteed non-None at this point)
    if evidence.observed_egress != evidence.expected_egress:
        return OracleResult.FAIL

    return OracleResult.PASS
