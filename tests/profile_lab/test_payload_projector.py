"""Tests for payload_projector.py — Chrome payload shape projection."""
from __future__ import annotations

import pytest

from tools.profile_lab import payload_projector as pp


def _raw_state(fields: list[dict]) -> dict:
    """Build a minimal raw chrome-state.json with a sendAnchor payload."""
    return {
        "state": {
            "sendAnchor": {
                "payload": {
                    "fields": fields,
                },
            },
        },
    }


def _field(name: str, type_: str, source: str = "unknown") -> dict:
    return {"type": type_, "source": source}


class TestProjection:
    def test_projects_24_field_payload(self) -> None:
        fields = [_field(f"f{i}", "string" if i % 2 == 0 else "number") for i in range(24)]
        raw = _raw_state(fields)
        snapshot = pp.project(raw)
        assert snapshot["schema"] == "payload-snapshot-v1"
        assert snapshot["field_count"] == 24
        assert len(snapshot["fields"]) == 24
        assert snapshot["fields"][0]["type"] == "string"
        assert snapshot["fields"][1]["type"] == "number"

    def test_projects_empty_payload(self) -> None:
        raw = _raw_state([])
        snapshot = pp.project(raw)
        assert snapshot["field_count"] == 0
        assert snapshot["fields"] == []

    def test_projects_single_field(self) -> None:
        raw = _raw_state([_field("f0", "string", "challenge_type")])
        snapshot = pp.project(raw)
        assert snapshot["field_count"] == 1
        assert snapshot["fields"][0]["source"] == "challenge_type"

    def test_preserves_field_order(self) -> None:
        fields = [_field(f"f{i}", "number") for i in range(5)]
        raw = _raw_state(fields)
        snapshot = pp.project(raw)
        types = [f["type"] for f in snapshot["fields"]]
        assert types == ["number"] * 5

    def test_projects_all_value_types(self) -> None:
        types = ["string", "number", "boolean", "object", "array", "null", "undefined", "function", "unknown"]
        fields = [_field(f"f{i}", t) for i, t in enumerate(types)]
        raw = _raw_state(fields)
        snapshot = pp.project(raw)
        for i, t in enumerate(types):
            assert snapshot["fields"][i]["type"] == t

    def test_projects_unknown_type_explicitly(self) -> None:
        """The 'unknown' type is explicitly allowed for complex expressions."""
        fields = [_field("f0", "unknown")]
        raw = _raw_state(fields)
        snapshot = pp.project(raw)
        assert snapshot["fields"][0]["type"] == "unknown"

    def test_projects_all_source_tags(self) -> None:
        sources = ["challenge_type", "timestamp", "constant", "vm_call", "opaque", "unknown"]
        fields = [_field(f"f{i}", "string", s) for i, s in enumerate(sources)]
        raw = _raw_state(fields)
        snapshot = pp.project(raw)
        for i, s in enumerate(sources):
            assert snapshot["fields"][i]["source"] == s


class TestValidation:
    def test_missing_state_raises(self) -> None:
        with pytest.raises(pp.ProjectionError, match="state"):
            pp.project({})

    def test_null_state_raises(self) -> None:
        with pytest.raises(pp.ProjectionError, match="state"):
            pp.project({"state": None})

    def test_missing_send_anchor_raises(self) -> None:
        with pytest.raises(pp.ProjectionError, match="sendAnchor"):
            pp.project({"state": {}})

    def test_missing_payload_raises(self) -> None:
        with pytest.raises(pp.ProjectionError, match="payload"):
            pp.project({"state": {"sendAnchor": {}}})

    def test_missing_fields_raises(self) -> None:
        with pytest.raises(pp.ProjectionError, match="fields"):
            pp.project({"state": {"sendAnchor": {"payload": {}}}})

    def test_non_list_fields_raises(self) -> None:
        with pytest.raises(pp.ProjectionError, match="fields"):
            pp.project({"state": {"sendAnchor": {"payload": {"fields": "not-a-list"}}}})

    def test_field_missing_type_raises(self) -> None:
        with pytest.raises(pp.ProjectionError, match="type"):
            pp.project(_raw_state([{}]))

    def test_field_invalid_type_raises(self) -> None:
        with pytest.raises(pp.ProjectionError, match="type"):
            pp.project(_raw_state([{"type": "invalid"}]))

    def test_field_arbitrary_type_tags_rejected(self) -> None:
        """Invented type tags must be rejected, not silently accepted."""
        for bad_type in ("integer", "float", "str", "bool", "dict", "list", "none", "nil", "any"):
            with pytest.raises(pp.ProjectionError, match="type"):
                pp.project(_raw_state([{"type": bad_type}]))

    def test_field_invalid_source_raises(self) -> None:
        with pytest.raises(pp.ProjectionError, match="source"):
            pp.project(_raw_state([{"type": "string", "source": "invalid"}]))

    def test_field_arbitrary_source_tags_rejected(self) -> None:
        """Invented source tags must be rejected, not silently accepted."""
        for bad_source in ("cookie", "token", "secret", "session", "auth", "custom"):
            with pytest.raises(pp.ProjectionError, match="source"):
                pp.project(_raw_state([{"type": "string", "source": bad_source}]))


class TestNoSecrets:
    def test_snapshot_contains_no_raw_values(self) -> None:
        import json
        fields = [_field(f"f{i}", "string") for i in range(24)]
        raw = _raw_state(fields)
        # Inject a secret into the raw state that must NOT appear in output.
        raw["state"]["sendAnchor"]["payload"]["secret_cookie"] = "session=abc123"
        snapshot = pp.project(raw)
        encoded = json.dumps(snapshot)
        assert "abc123" not in encoded
        assert "session" not in encoded
        assert "secret_cookie" not in encoded

    def test_snapshot_contains_only_allowed_keys(self) -> None:
        fields = [_field("f0", "string")]
        raw = _raw_state(fields)
        snapshot = pp.project(raw)
        assert set(snapshot.keys()) == {"schema", "field_count", "fields"}
        for f in snapshot["fields"]:
            assert set(f.keys()) == {"index", "type", "source"}
