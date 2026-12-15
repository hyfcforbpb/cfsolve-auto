"""Atomic JSON incident store with content-based deduplication.

Writes are atomic (write-to-temp then ``os.replace``) so a crash mid-write
never corrupts the store. Secret material is never persisted — only the
allowlisted, non-sensitive fields of each model survive serialisation.
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from cfsolve_auto.maintenance.models import Candidate, Incident


class IncidentStore:
    """A local JSON-file-backed store for incidents and their candidates."""

    def __init__(self, path: Path | str) -> None:
        self._path = Path(path)
        self._incidents: dict[str, Incident] = {}
        self._candidates: dict[str, Candidate] = {}
        if self._path.exists():
            self._load()

    # ------------------------------------------------------------------ read

    def _load(self) -> None:
        data = json.loads(self._path.read_text(encoding="utf-8"))
        for raw in data.get("incidents", []):
            incident = Incident.from_dict(raw)
            self._incidents[incident.id] = incident
        for raw in data.get("candidates", []):
            candidate = Candidate.from_dict(raw)
            self._candidates[self._candidate_key(candidate)] = candidate

    # ----------------------------------------------------------------- write

    def _save(self) -> None:
        payload = {
            "incidents": [inc.to_dict() for inc in self._incidents.values()],
            "candidates": [c.to_dict() for c in self._candidates.values()],
        }
        self._path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            dir=str(self._path.parent), suffix=".tmp", prefix=".incidents-"
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2, sort_keys=True)
                fh.write("\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_name, self._path)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    # ------------------------------------------------------------------- API

    def add(self, incident: Incident) -> str:
        """Add an incident, deduplicating by content-stable ID. Returns the ID."""
        self._incidents[incident.id] = incident
        self._save()
        return incident.id

    def get(self, incident_id: str) -> Incident | None:
        return self._incidents.get(incident_id)

    def all(self) -> list[Incident]:
        return list(self._incidents.values())

    def add_candidate(self, candidate: Candidate) -> None:
        self._candidates[self._candidate_key(candidate)] = candidate
        self._save()

    def candidates_for(self, incident_id: str) -> list[Candidate]:
        return [
            c for c in self._candidates.values() if c.incident_id == incident_id
        ]

    def expire_stale_candidates(self, current_base_sha: str) -> int:
        """Remove candidates whose base_sha differs from the current one.

        Returns the number of candidates expired.
        """
        stale_keys = [
            key
            for key, cand in self._candidates.items()
            if cand.base_sha != current_base_sha
        ]
        for key in stale_keys:
            del self._candidates[key]
        if stale_keys:
            self._save()
        return len(stale_keys)

    # --------------------------------------------------------------- helpers

    @staticmethod
    def _candidate_key(candidate: Candidate) -> str:
        return f"{candidate.incident_id}:{candidate.kind.value}"
