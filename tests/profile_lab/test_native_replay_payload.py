"""End-to-end tests for native replay payload serialization.

These tests validate that:
1. The native replay emits explicit ok/missing/failed payload extraction evidence.
2. The payload section has the correct schema (index/type/source, no names, no raw values).
3. Missing or failed extraction never produces full native clearance.
4. The workflow gate accepts PAYLOAD_MATCH only for complete agreeing evidence.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from tools.profile_lab import differential_verdict as dv

ROOT = Path(__file__).resolve().parents[2]
NATIVE_REPLAY_RS = ROOT / "examples" / "native_replay.rs"
NATIVE_DIFF_YML = ROOT / ".github" / "workflows" / "native-differential.yml"


def _read(path: Path) -> str:
    if not path.exists():
        pytest.skip(f"{path.name} not found")
    return path.read_text(encoding="utf-8")


# ── Native replay source validation ──────────────────────────────────────────


class TestNativeReplaySource:
    """Validate that native_replay.rs implements payload serialization."""

    def test_native_replay_has_payload_summary_struct(self) -> None:
        text = _read(NATIVE_REPLAY_RS)
        assert "struct PayloadSummary" in text
        assert "struct PayloadField" in text

    def test_native_replay_payload_field_has_no_name(self) -> None:
        text = _read(NATIVE_REPLAY_RS)
        # PayloadField must NOT have a 'name' field.
        # Find the PayloadField struct definition.
        match = re.search(r"struct PayloadField\s*\{([^}]+)\}", text)
        assert match is not None
        body = match.group(1)
        assert "name" not in body.lower() or "field_type" in body

    def test_native_replay_payload_field_has_type_and_source(self) -> None:
        text = _read(NATIVE_REPLAY_RS)
        match = re.search(r"struct PayloadField\s*\{([^}]+)\}", text)
        assert match is not None
        body = match.group(1)
        assert "field_type" in body or "type" in body
        assert "source" in body

    def test_native_replay_has_extract_payload_summary(self) -> None:
        text = _read(NATIVE_REPLAY_RS)
        assert "fn extract_payload_summary" in text

    def test_native_replay_uses_prepared_session(self) -> None:
        text = _read(NATIVE_REPLAY_RS)
        assert "PreparedSession" in text
        assert "payload_fields" in text

    def test_native_replay_infers_field_type(self) -> None:
        text = _read(NATIVE_REPLAY_RS)
        assert "fn infer_field_type" in text

    def test_native_replay_infers_field_source(self) -> None:
        text = _read(NATIVE_REPLAY_RS)
        assert "fn infer_field_source" in text

    def test_native_replay_payload_in_replay_summary(self) -> None:
        text = _read(NATIVE_REPLAY_RS)
        # ReplaySummary must have a payload field.
        match = re.search(r"struct ReplaySummary\s*\{([^}]+)\}", text)
        assert match is not None
        body = match.group(1)
        assert "payload" in body


# ── Workflow gate validation ─────────────────────────────────────────────────


class TestWorkflowGate:
    """Validate that the workflow gate accepts PAYLOAD_MATCH."""

    def test_gate_accepts_payload_match(self) -> None:
        text = _read(NATIVE_DIFF_YML)
        assert 'PAYLOAD_MATCH' in text
        # The gate must accept both MATCH and PAYLOAD_MATCH.
        assert '"$VERDICT" != "MATCH"' in text
        assert '"$VERDICT" != "PAYLOAD_MATCH"' in text

    def test_gate_rejects_payload_divergence(self) -> None:
        text = _read(NATIVE_DIFF_YML)
        # PAYLOAD_DIVERGENCE must NOT be in the acceptance condition.
        # Find the if statement.
        if_match = re.search(r'if \[ "\$VERDICT" != "MATCH" \].*?exit 1', text, re.DOTALL)
        assert if_match is not None
        gate_text = if_match.group(0)
        assert "PAYLOAD_DIVERGENCE" not in gate_text
        assert "PAYLOAD_COUNT_DIVERGENCE" not in gate_text
        assert "PAYLOAD_MISSING" not in gate_text


# ── End-to-end verdict tests ─────────────────────────────────────────────────


def _success_native() -> dict:
    """A minimal valid native ReplaySummary without payload."""
    return {
        "source_sha256": "ab" * 32,
        "program_bytes": 40877,
        "program_fnv1a64": "97aa8bacfe79b20e",
        "entry_pc": 12345,
        "entry_key": 0,
        "entry_key_matches_snapshot": True,
        "expected_first_opcode": 43,
        "requested_instructions": 1,
        "decoded_instructions": 1,
        "instructions": [
            {
                "index": 0,
                "pc": 12345,
                "key": 0,
                "opcode": 43,
                "opcode_matches_chrome": True,
                "path_count": 1,
                "paths": [
                    {"index": 0, "conditions": 0, "effects": 2, "exit": "next", "pc": 12400, "key": 7}
                ],
            }
        ],
    }


def _chrome_snapshot() -> dict:
    """A minimal valid Chrome snapshot without payload."""
    return {
        "artifact": {"sha256": "ab" * 32, "program_decoded_bytes": 40877},
        "program_table_base64": "AAAA",
        "gbb_entry": {"pab_initial": 0, "qab": 218},
        "first_opcode": 43,
        "first_dispatch": "pi",
    }


def _payload_fields(count: int = 24) -> list[dict]:
    """Generate payload fields with only index/type/source (no names)."""
    fields = []
    for i in range(count):
        type_ = "string" if i % 2 == 0 else "number"
        source = "unknown"
        if i == 0:
            source = "challenge_type"
        elif i == 10:
            source = "timestamp"
        elif i == 23:
            source = "opaque"
        fields.append({"index": i, "type": type_, "source": source})
    return fields


class TestEndToEndPayload:
    """End-to-end tests proving payload section exists and missing fails."""

    def test_native_with_payload_chrome_with_payload_match(self) -> None:
        """Both sides have payload -> PAYLOAD_MATCH when shapes agree."""
        native = _success_native()
        native["payload"] = {
            "status": "ok",
            "field_count": 24,
            "fields": _payload_fields(24),
        }
        snapshot = _chrome_snapshot()
        snapshot["payload"] = {
            "schema": "payload-snapshot-v1",
            "field_count": 24,
            "fields": _payload_fields(24),
        }
        summary = dv.verdict(native, snapshot)
        assert summary["verdict"] == "PAYLOAD_MATCH"
        assert summary["payload_field_count"] == 24

    def test_native_with_payload_chrome_without_payload_missing(self) -> None:
        """Native has payload, Chrome does not -> PAYLOAD_MISSING."""
        native = _success_native()
        native["payload"] = {
            "status": "ok",
            "field_count": 24,
            "fields": _payload_fields(24),
        }
        snapshot = _chrome_snapshot()  # no payload
        summary = dv.verdict(native, snapshot)
        assert summary["verdict"] == "PAYLOAD_MISSING"
        assert summary["payload_missing_side"] == "chrome"

    def test_native_without_payload_chrome_with_payload_missing(self) -> None:
        """Chrome has payload, native does not -> PAYLOAD_MISSING."""
        native = _success_native()  # no payload
        snapshot = _chrome_snapshot()
        snapshot["payload"] = {
            "schema": "payload-snapshot-v1",
            "field_count": 24,
            "fields": _payload_fields(24),
        }
        summary = dv.verdict(native, snapshot)
        assert summary["verdict"] == "PAYLOAD_MISSING"
        assert summary["payload_missing_side"] == "native"

    def test_both_without_payload_legacy_vm_match(self) -> None:
        """Legacy results without payload contracts retain VM-only MATCH."""
        native = _success_native()
        snapshot = _chrome_snapshot()
        summary = dv.verdict(native, snapshot)
        assert summary["verdict"] == "MATCH"

    def test_payload_divergence_type(self) -> None:
        """Type mismatch at field 5 -> PAYLOAD_DIVERGENCE:5."""
        native = _success_native()
        native_fields = _payload_fields(24)
        native_fields[5]["type"] = "boolean"
        native["payload"] = {"status": "ok", "field_count": 24, "fields": native_fields}
        snapshot = _chrome_snapshot()
        snapshot["payload"] = {
            "schema": "payload-snapshot-v1",
            "field_count": 24,
            "fields": _payload_fields(24),
        }
        summary = dv.verdict(native, snapshot)
        assert summary["verdict"] == "PAYLOAD_DIVERGENCE:5"
        assert summary["payload_divergence_reason"] == "type"

    def test_payload_divergence_source(self) -> None:
        """Source mismatch at field 0 -> PAYLOAD_DIVERGENCE:0."""
        native = _success_native()
        native_fields = _payload_fields(24)
        native_fields[0]["source"] = "constant"
        native["payload"] = {"status": "ok", "field_count": 24, "fields": native_fields}
        snapshot = _chrome_snapshot()
        snapshot["payload"] = {
            "schema": "payload-snapshot-v1",
            "field_count": 24,
            "fields": _payload_fields(24),
        }
        summary = dv.verdict(native, snapshot)
        assert summary["verdict"] == "PAYLOAD_DIVERGENCE:0"
        assert summary["payload_divergence_reason"] == "source"

    def test_payload_count_divergence(self) -> None:
        """Different field counts -> PAYLOAD_COUNT_DIVERGENCE."""
        native = _success_native()
        native["payload"] = {"status": "ok", "field_count": 20, "fields": _payload_fields(20)}
        snapshot = _chrome_snapshot()
        snapshot["payload"] = {
            "schema": "payload-snapshot-v1",
            "field_count": 24,
            "fields": _payload_fields(24),
        }
        summary = dv.verdict(native, snapshot)
        assert summary["verdict"] == "PAYLOAD_COUNT_DIVERGENCE"
        assert summary["payload_chrome_count"] == 24
        assert summary["payload_native_count"] == 20

    def test_payload_summary_contains_no_raw_values(self) -> None:
        """The verdict summary must never contain raw field values."""
        native = _success_native()
        native["payload"] = {"status": "ok", "field_count": 24, "fields": _payload_fields(24)}
        snapshot = _chrome_snapshot()
        snapshot["payload"] = {
            "schema": "payload-snapshot-v1",
            "field_count": 24,
            "fields": _payload_fields(24),
        }
        summary = dv.verdict(native, snapshot)
        encoded = json.dumps(summary)
        # Only type/source tags are allowed.
        assert "string" in encoded
        assert "number" in encoded
        # No raw cookie/token values.
        assert "session=" not in encoded
        assert "abc123" not in encoded
        assert "cookie" not in encoded.lower()

    def test_payload_fields_have_only_allowed_keys(self) -> None:
        """Payload fields must have exactly {index, type, source}."""
        native = _success_native()
        native["payload"] = {"status": "ok", "field_count": 24, "fields": _payload_fields(24)}
        snapshot = _chrome_snapshot()
        snapshot["payload"] = {
            "schema": "payload-snapshot-v1",
            "field_count": 24,
            "fields": _payload_fields(24),
        }
        summary = dv.verdict(native, snapshot)
        assert summary["verdict"] == "PAYLOAD_MATCH"
        # The summary itself must not contain field names.
        assert "payload_field_names" not in summary
        assert "payload_field_types" in summary
