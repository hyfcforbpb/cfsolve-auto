"""Tests for the deterministic maintenance classifier."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cfsolve_auto.maintenance.classifier import classify
from cfsolve_auto.maintenance.models import (
    Candidate,
    Classification,
    Evidence,
    Incident,
)

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "incidents"


def _make_incident(**evidence_kwargs) -> Incident:
    evidence = Evidence(**evidence_kwargs)
    return Incident(
        target_host="example.com",
        kind="clearance_failure",
        base_sha="abc123",
        evidence=evidence,
    )


def _load_fixture(name: str) -> Incident:
    data = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    return Incident.from_dict(data)


class TestClassificationStates:
    def test_classification_enum_has_required_states(self) -> None:
        for state in (
            "TARGET",
            "NETWORK",
            "RUNNER",
            "RATE_LIMIT",
            "UPSTREAM",
            "PROFILE",
            "DEPENDENCY",
            "CORE_EVOLUTION",
            "AMBIGUOUS",
        ):
            assert hasattr(Classification, state), state


class TestProfileStale:
    def test_profile_stale_evidence_yields_profile_only_candidate(self) -> None:
        incident = _load_fixture("profile_stale.json")
        result = classify(incident)
        assert result.classification is Classification.PROFILE
        assert len(result.candidates) == 1
        assert result.candidates[0].kind is Classification.PROFILE

    def test_profile_stale_candidate_is_profile_only(self) -> None:
        incident = _make_incident(
            profile_stale=True,
            signals=["profile_stale"],
        )
        result = classify(incident)
        assert result.classification is Classification.PROFILE
        assert all(c.kind is Classification.PROFILE for c in result.candidates)


class TestAmbiguous:
    def test_ambiguous_evidence_yields_no_candidate(self) -> None:
        incident = _load_fixture("ambiguous.json")
        result = classify(incident)
        assert result.classification is Classification.AMBIGUOUS
        assert result.candidates == []

    def test_insufficient_evidence_stays_ambiguous(self) -> None:
        incident = _make_incident(signals=[])
        result = classify(incident)
        assert result.classification is Classification.AMBIGUOUS
        assert result.candidates == []

    def test_conflicting_signals_stay_ambiguous(self) -> None:
        incident = _make_incident(
            signals=["network_error", "upstream_changed", "profile_stale"],
        )
        result = classify(incident)
        assert result.classification is Classification.AMBIGUOUS
        assert result.candidates == []


class TestOtherStates:
    @pytest.mark.parametrize(
        "signal,expected",
        [
            ("target_changed", Classification.TARGET),
            ("network_error", Classification.NETWORK),
            ("runner_crash", Classification.RUNNER),
            ("rate_limited", Classification.RATE_LIMIT),
            ("upstream_changed", Classification.UPSTREAM),
            ("dependency_broken", Classification.DEPENDENCY),
            ("core_evolution", Classification.CORE_EVOLUTION),
        ],
    )
    def test_single_clear_signal_classifies(
        self, signal: str, expected: Classification
    ) -> None:
        incident = _make_incident(signals=[signal])
        result = classify(incident)
        assert result.classification is expected
        assert len(result.candidates) == 1
        assert result.candidates[0].kind is expected


class TestCandidateExpiry:
    def test_candidate_carries_base_sha(self) -> None:
        incident = _make_incident(signals=["profile_stale"], profile_stale=True)
        result = classify(incident)
        assert result.candidates[0].base_sha == incident.base_sha
