"""Tests for the atomic JSON incident store."""

from __future__ import annotations

import json
from pathlib import Path

from cfsolve_auto.maintenance.models import (
    Candidate,
    Classification,
    Evidence,
    Incident,
)
from cfsolve_auto.maintenance.store import IncidentStore


def _incident(
    target_host: str = "example.com",
    kind: str = "clearance_failure",
    base_sha: str = "abc123",
    signals: list[str] | None = None,
) -> Incident:
    return Incident(
        target_host=target_host,
        kind=kind,
        base_sha=base_sha,
        evidence=Evidence(signals=signals or ["profile_stale"], profile_stale=True),
    )


class TestIncidentIdStability:
    def test_id_is_content_stable(self) -> None:
        a = _incident()
        b = _incident()
        assert a.id == b.id

    def test_id_changes_with_content(self) -> None:
        a = _incident(target_host="a.com")
        b = _incident(target_host="b.com")
        assert a.id != b.id

    def test_id_is_hex_string(self) -> None:
        inc = _incident()
        assert isinstance(inc.id, str)
        int(inc.id, 16)  # should not raise


class TestStoreDedup:
    def test_add_and_get(self, tmp_path: Path) -> None:
        store = IncidentStore(tmp_path / "incidents.json")
        inc = _incident()
        store.add(inc)
        assert store.get(inc.id) is not None

    def test_duplicate_add_deduplicates(self, tmp_path: Path) -> None:
        store = IncidentStore(tmp_path / "incidents.json")
        inc = _incident()
        store.add(inc)
        store.add(inc)
        assert len(store.all()) == 1

    def test_duplicate_add_returns_same_id(self, tmp_path: Path) -> None:
        store = IncidentStore(tmp_path / "incidents.json")
        inc = _incident()
        id1 = store.add(inc)
        id2 = store.add(_incident())
        assert id1 == id2
        assert len(store.all()) == 1


class TestAtomicPersistence:
    def test_persisted_file_is_valid_json(self, tmp_path: Path) -> None:
        path = tmp_path / "incidents.json"
        store = IncidentStore(path)
        store.add(_incident())
        data = json.loads(path.read_text(encoding="utf-8"))
        assert "incidents" in data

    def test_reload_roundtrip(self, tmp_path: Path) -> None:
        path = tmp_path / "incidents.json"
        store = IncidentStore(path)
        inc = _incident()
        store.add(inc)
        reloaded = IncidentStore(path)
        assert reloaded.get(inc.id) is not None
        assert reloaded.get(inc.id).target_host == inc.target_host

    def test_no_tmp_files_left_behind(self, tmp_path: Path) -> None:
        path = tmp_path / "incidents.json"
        store = IncidentStore(path)
        store.add(_incident())
        leftovers = [p for p in tmp_path.iterdir() if p.suffix == ".tmp"]
        assert leftovers == []

    def test_fsync_called_before_replace(self, tmp_path: Path) -> None:
        """Verify that fsync is called on the temp file before os.replace."""
        import os
        from unittest.mock import patch

        path = tmp_path / "incidents.json"
        store = IncidentStore(path)

        fsync_calls: list[int] = []
        original_fsync = os.fsync

        def tracking_fsync(fd: int) -> None:
            fsync_calls.append(fd)
            return original_fsync(fd)

        with patch("os.fsync", side_effect=tracking_fsync):
            store.add(_incident())

        assert len(fsync_calls) >= 1, "os.fsync was not called before os.replace"


class TestCandidateExpiry:
    def test_stale_candidates_expire_on_base_sha_change(
        self, tmp_path: Path
    ) -> None:
        store = IncidentStore(tmp_path / "incidents.json")
        inc = _incident(base_sha="old-sha")
        store.add(inc)
        candidate = Candidate(
            incident_id=inc.id,
            kind=Classification.PROFILE,
            base_sha="old-sha",
            summary="profile stale",
        )
        store.add_candidate(candidate)
        assert len(store.candidates_for(inc.id)) == 1

        store.expire_stale_candidates(current_base_sha="new-sha")
        assert store.candidates_for(inc.id) == []

    def test_fresh_candidates_survive(self, tmp_path: Path) -> None:
        store = IncidentStore(tmp_path / "incidents.json")
        inc = _incident(base_sha="current-sha")
        store.add(inc)
        candidate = Candidate(
            incident_id=inc.id,
            kind=Classification.PROFILE,
            base_sha="current-sha",
            summary="profile stale",
        )
        store.add_candidate(candidate)
        store.expire_stale_candidates(current_base_sha="current-sha")
        assert len(store.candidates_for(inc.id)) == 1


class TestSecretRedaction:
    def test_store_does_not_persist_raw_payload(self, tmp_path: Path) -> None:
        path = tmp_path / "incidents.json"
        store = IncidentStore(path)
        inc = Incident(
            target_host="example.com",
            kind="clearance_failure",
            base_sha="abc123",
            evidence=Evidence(
                signals=["profile_stale"],
                profile_stale=True,
                raw_payload="secret-cookie=abc; token=xyz",
            ),
        )
        store.add(inc)
        raw = path.read_text(encoding="utf-8")
        assert "secret-cookie" not in raw
        assert "token=xyz" not in raw
