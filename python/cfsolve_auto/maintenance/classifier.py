"""Deterministic rule-based classifier for maintenance incidents.

The classifier maps allowlisted evidence signals to a single root-cause
classification. When evidence is insufficient or conflicting, the incident
stays ``AMBIGUOUS`` and no candidate is produced — we never guess.
"""

from __future__ import annotations

from cfsolve_auto.maintenance.models import (
    Candidate,
    Classification,
    ClassificationResult,
    Incident,
)

# Maps a single unambiguous signal to its classification.
_SIGNAL_TO_CLASSIFICATION: dict[str, Classification] = {
    "target_changed": Classification.TARGET,
    "network_error": Classification.NETWORK,
    "runner_crash": Classification.RUNNER,
    "rate_limited": Classification.RATE_LIMIT,
    "upstream_changed": Classification.UPSTREAM,
    "profile_stale": Classification.PROFILE,
    "dependency_broken": Classification.DEPENDENCY,
    "core_evolution": Classification.CORE_EVOLUTION,
}

_SUMMARIES: dict[Classification, str] = {
    Classification.TARGET: "Target site behaviour changed",
    Classification.NETWORK: "Network-level failure observed",
    Classification.RUNNER: "Runner process crashed",
    Classification.RATE_LIMIT: "Upstream rate limit triggered",
    Classification.UPSTREAM: "Upstream dependency changed",
    Classification.PROFILE: "Browser profile is stale",
    Classification.DEPENDENCY: "Dependency is broken",
    Classification.CORE_EVOLUTION: "Core engine evolution required",
}


def classify(incident: Incident) -> ClassificationResult:
    """Classify an incident deterministically from its evidence signals.

    Rules:
    - No signals → AMBIGUOUS, no candidates.
    - Exactly one distinct classification across all signals → that
      classification with a single candidate.
    - Multiple distinct classifications (conflicting evidence) → AMBIGUOUS,
      no candidates.
    """
    signals = incident.evidence.signals
    if not signals:
        return ClassificationResult(
            incident_id=incident.id,
            classification=Classification.AMBIGUOUS,
            candidates=[],
        )

    classifications: set[Classification] = set()
    for signal in signals:
        mapped = _SIGNAL_TO_CLASSIFICATION.get(signal)
        if mapped is not None:
            classifications.add(mapped)

    if len(classifications) != 1:
        # Zero recognised signals, or conflicting signals — stay ambiguous.
        return ClassificationResult(
            incident_id=incident.id,
            classification=Classification.AMBIGUOUS,
            candidates=[],
        )

    kind = next(iter(classifications))
    candidate = Candidate(
        incident_id=incident.id,
        kind=kind,
        base_sha=incident.base_sha,
        summary=_SUMMARIES[kind],
    )
    return ClassificationResult(
        incident_id=incident.id,
        classification=kind,
        candidates=[candidate],
    )
