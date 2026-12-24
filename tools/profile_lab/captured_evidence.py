"""Build and validate the sanitized captured-session 00–07 evidence bundle.

This module is an offline artifact assembler, not a replay, CI, browser, or network
runner. Every input must be an explicit local artifact descriptor with byte length and
SHA-256. It never fills missing values with placeholders, never emits input paths or raw
challenge material, and never publishes a partial bundle.

The request schema is ``captured-evidence-request/v1``::

    {"schema": "captured-evidence-request/v1", "artifacts": {name: descriptor}}

A descriptor is ``{"path": str, "bytes": int, "sha256": str}``. Relative paths
are resolved beside the document containing the descriptor. The required artifact names
are source, program, source_control, runtime, prefix, native_replay, differential,
listing, installation, payload_codec, payload_oracle, production_plaintext, wire_oracle,
production_wire, raw_request, raw_response, stage2_program, stage2, clean_frame,
clean_frame_evidence, native_verification, native_execution, profile_preflight, loopback,
and acceptance. Proof envelope
schemas are versioned and strict; see the tests for complete hermetic examples.
Independent oracle and native verification artifacts are mandatory producer inputs,
not evidence that can be invented by this assembler. Private bytes are never published.
"""

from __future__ import annotations

import argparse
import base64
import binascii
from dataclasses import dataclass
import hashlib
import io
import json
from pathlib import Path
import shutil
import tempfile
from typing import Any
import zipfile

from tools.profile_lab import native_buytea_canary as canary
from tools.profile_lab.jsd_clean_frame import validate_clean_frame


_PREFIX_STEPS = 13
_SAFARI_USER_AGENT = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) "
    "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.6.3 Mobile/15E148 Safari/604.1"
)
_LITERAL_ORACLE = (
    (0, 211, 1, 2, 182, 5, 2),
    (5, 2, 6, 95, 182, 10, 95),
    (10, 95, 11, 230, 182, 15, 230),
    (15, 230, 16, 203, 182, 20, 203),
    (20, 203, 21, 106, 182, 25, 106),
    (25, 106, 26, 23, 182, 30, 23),
    (30, 23, 31, 142, 182, 35, 142),
    (35, 142, 36, 67, 182, 40, 67),
    (40, 67, 41, 82, 182, 45, 82),
    (45, 82, 46, 79, 182, 50, 79),
    (50, 79, 56, 255, 151, 125, 255),
    (125, 255, 126, 238, 238, 128, 238),
    (128, 238, 37661, 211, 182, None, 211),
)
_MAX_REQUEST_BYTES = 1_048_576
_MAX_PROOF_BYTES = 16_777_216
_REQUIRED_ARTIFACTS = frozenset({
    "source", "program", "source_control", "runtime", "prefix", "native_replay",
    "differential", "listing", "installation", "payload_codec", "clean_frame",
    "clean_frame_evidence", "profile_preflight", "loopback", "acceptance",
    "payload_oracle", "wire_oracle", "raw_request", "raw_response",
    "stage2_program", "stage2", "native_verification",
    "native_execution", "production_plaintext", "production_wire",
})
_JSON_ARTIFACTS = _REQUIRED_ARTIFACTS - {
    "source", "program", "raw_request", "raw_response", "stage2_program",
    "production_plaintext",
}
_ZERO_LISTING_FIELDS = (
    "failures_total", "past_end", "undecoded", "no_handler", "faults",
    "too_many_paths", "depth_limited", "unfollowed", "throwing",
    "static_find_calls", "static_machine_calls", "static_entry_retries",
)
_PROOF_SCHEMAS = {
    "listing": "captured-listing-evidence/v1",
    "installation": "captured-installation-evidence/v1",
    "payload_codec": "captured-payload-codec-evidence/v1",
    "profile_preflight": "safari-profile-preflight-evidence/v1",
    "loopback": "captured-real-loopback-evidence/v1",
    "acceptance": "native-acceptance-offline-evidence/v1",
}
_OUTPUT_NAMES = {
    "listing": "02-captured-listing.json",
    "installation": "03-captured-installation.json",
    "payload_codec": "04-payload-codec.json",
    "profile_preflight": "05-safari-profile-preflight.json",
    "loopback": "06-first-post-loopback.json",
    "acceptance": "07-acceptance-offline.json",
}
_EXTRA_PROOF_FIELDS = {
    "profile_preflight": {"same_intended_identity", "native_deserialization", "inverse_properties"},
}


@dataclass(frozen=True)
class _Artifact:
    path: Path
    data: bytes
    sha256: str


class _Report:
    def __init__(self) -> None:
        self.missing: set[str] = set()
        self.invalid: set[tuple[str, str]] = set()

    def fail(self, artifact: str, reason: str) -> None:
        self.invalid.add((artifact, reason))

    @property
    def blocked(self) -> bool:
        return bool(self.missing or self.invalid)

    def result(self) -> dict[str, Any]:
        return {
            "status": "BLOCKED",
            "missing": sorted(self.missing),
            "invalid": [
                {"artifact": artifact, "reason": reason}
                for artifact, reason in sorted(self.invalid)
            ],
        }


def _json_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _parse_json(data: bytes) -> Any:
    return json.loads(data, object_pairs_hook=canary._unique_json_object)


def _load_descriptor(
    descriptor: Any,
    base: Path,
    name: str,
    report: _Report,
) -> _Artifact | None:
    if (
        not isinstance(descriptor, dict)
        or set(descriptor) != {"path", "bytes", "sha256"}
        or not isinstance(descriptor.get("path"), str)
        or not descriptor["path"]
        or type(descriptor.get("bytes")) is not int
        or descriptor["bytes"] < 0
        or not isinstance(descriptor.get("sha256"), str)
    ):
        report.fail(name, "descriptor_invalid")
        return None
    path = Path(descriptor["path"])
    if not path.is_absolute():
        path = base / path
    try:
        path = path.resolve(strict=True)
    except OSError:
        report.missing.add(name)
        return None
    if path.is_symlink() or not path.is_file():
        report.fail(name, "descriptor_invalid")
        return None
    try:
        data = path.read_bytes()
    except OSError:
        report.missing.add(name)
        return None
    digest = hashlib.sha256(data).hexdigest()
    if len(data) != descriptor["bytes"] or digest != descriptor["sha256"]:
        report.fail(name, "descriptor_mismatch")
        return None
    return _Artifact(path=path, data=data, sha256=digest)


def _read_request(path: Path, report: _Report) -> dict[str, _Artifact] | None:
    try:
        resolved = path.resolve(strict=True)
        if resolved.is_symlink() or not resolved.is_file():
            report.fail("request", "descriptor_invalid")
            return None
        data = resolved.read_bytes()
    except OSError:
        report.missing.add("request")
        return None
    if len(data) > _MAX_REQUEST_BYTES:
        report.fail("request", "too_large")
        return None
    try:
        request = _parse_json(data)
    except (UnicodeError, ValueError):
        report.fail("request", "json_invalid")
        return None
    if (
        not isinstance(request, dict)
        or set(request) != {"schema", "artifacts"}
        or request.get("schema") != "captured-evidence-request/v1"
        or not isinstance(request.get("artifacts"), dict)
    ):
        report.fail("request", "schema_invalid")
        return None
    descriptors = request["artifacts"]
    if any(not isinstance(name, str) for name in descriptors):
        report.fail("request", "schema_invalid")
        return None
    extras = set(descriptors) - _REQUIRED_ARTIFACTS
    if extras:
        report.fail("request", "unexpected_artifact")
    report.missing.update(_REQUIRED_ARTIFACTS - set(descriptors))
    if report.blocked:
        return None
    artifacts: dict[str, _Artifact] = {}
    for name in sorted(_REQUIRED_ARTIFACTS):
        artifact = _load_descriptor(descriptors[name], resolved.parent, name, report)
        if artifact is not None:
            artifacts[name] = artifact
    if report.blocked:
        return None
    for name in sorted(_JSON_ARTIFACTS):
        if len(artifacts[name].data) > _MAX_PROOF_BYTES:
            report.fail(name, "too_large")
    if report.blocked:
        return None
    return artifacts


def _documents(artifacts: dict[str, _Artifact], report: _Report) -> dict[str, Any]:
    documents: dict[str, Any] = {}
    for name in sorted(_JSON_ARTIFACTS):
        try:
            documents[name] = _parse_json(artifacts[name].data)
        except (UnicodeError, ValueError):
            report.fail(name, "json_invalid")
    return documents


def _exact(document: Any, fields: set[str]) -> bool:
    return isinstance(document, dict) and set(document) == fields


def _load_runtime(
    runtime: Any,
    base: Path,
    report: _Report,
) -> dict[str, _Artifact] | None:
    fields = {
        "schema", "head_sha", "native_build", "native_runner", "wheel", "profile",
        "packaged_profile", "installed_profile", "native_only", "has_jsd_clean_frame",
    }
    if not _exact(runtime, fields) or runtime.get("schema") != "native-runtime-evidence/v1":
        report.fail("runtime", "schema_invalid")
        return None
    loaded: dict[str, _Artifact] = {}
    for name in (
        "native_build", "native_runner", "wheel", "profile", "packaged_profile", "installed_profile",
    ):
        artifact = _load_descriptor(runtime[name], base, f"runtime.{name}", report)
        if artifact is not None:
            loaded[name] = artifact
    if report.blocked:
        return None
    return loaded


def _source_identity(document: Any, report: _Report) -> dict[str, Any] | None:
    fields = {
        "schema", "head_sha", "source_sha", "clean_tree", "reviewed",
        "full_ci_run_id", "full_ci_sha", "full_ci_conclusion",
    }
    if not _exact(document, fields) or document.get("schema") != "source-control-evidence/v1":
        report.fail("source_control", "schema_invalid")
        return None
    schema = {
        "head_sha": ("git_sha",), "source_sha": ("git_sha",),
        "clean_tree": True, "reviewed": True,
        "full_ci_run_id": canary._POSITIVE, "full_ci_sha": ("git_sha",),
        "full_ci_conclusion": "success",
    }
    if not canary._matches_schema({key: document[key] for key in schema}, schema):
        report.fail("source_control", "attestation_invalid")
        return None
    if document["head_sha"] != document["source_sha"] or document["full_ci_sha"] != document["source_sha"]:
        report.fail("source_control", "source_identity")
        return None
    return document


def _fnv1a64(data: bytes) -> int:
    value = 0xCBF29CE484222325
    for byte in data:
        value ^= byte
        value = (value * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return value


def _verify_program_descriptor(
    descriptor: Any,
    program: _Artifact,
    name: str,
    report: _Report,
) -> bool:
    if (
        not isinstance(descriptor, dict)
        or descriptor.get("bytes") != len(program.data)
        or descriptor.get("sha256") != program.sha256
        or descriptor.get("fnv1a64") != f"{_fnv1a64(program.data):016x}"
    ):
        report.fail(name, "program_identity")
        return False
    return True


def _literal_oracle_steps() -> list[dict[str, Any]]:
    return [
        {
            "seq": seq,
            "entry": {"pc": pc, "inputKey": key},
            "decoderPost": {"pc": decoder_pc, "inputKey": decoder_key},
            "opcode": opcode,
            "next": {"pc": next_pc, "inputKey": next_key},
            "captured": True,
        }
        for seq, (pc, key, decoder_pc, decoder_key, opcode, next_pc, next_key)
        in enumerate(_LITERAL_ORACLE)
    ]


def _prefix_and_replay(
    prefix: Any,
    replay: Any,
    differential: Any,
    artifacts: dict[str, _Artifact],
    runtime: dict[str, _Artifact],
    source_sha: str,
    report: _Report,
) -> tuple[list[dict], list[dict], str] | None:
    prefix_fields = {
        "schema", "mode", "continuous", "requestedSteps", "capturedSteps", "complete",
        "sourceSha256", "program", "steps", "errors",
    }
    valid = _exact(prefix, prefix_fields) and prefix.get("schema") == "captured-prefix-v1"
    if not valid:
        report.fail("prefix", "schema_invalid")
        return None
    if (
        prefix.get("mode") != "captured-prefix"
        or prefix.get("continuous") is not False
        or prefix.get("requestedSteps") != _PREFIX_STEPS
        or prefix.get("capturedSteps") != _PREFIX_STEPS
        or prefix.get("complete") is not True
        or prefix.get("sourceSha256") != artifacts["source"].sha256
        or prefix.get("errors") != []
        or not isinstance(prefix.get("steps"), list)
        or len(prefix["steps"]) != _PREFIX_STEPS
    ):
        report.fail("prefix", "chain_invalid")
        return None
    _verify_program_descriptor(prefix["program"], artifacts["program"], "prefix", report)

    oracle_steps: list[dict] = []
    capture_identities: list[dict] = []
    step_fields = {"seq", "entry", "decoderPost", "opcode", "next", "captured", "capture", "semantic", "mapped"}
    for index, step in enumerate(prefix["steps"]):
        if not _exact(step, step_fields):
            report.fail("prefix", "step_schema")
            continue
        oracle = {key: step[key] for key in ("seq", "entry", "decoderPost", "opcode", "next", "captured")}
        if not canary._matches_schema(oracle, canary._ORACLE_STEP_SCHEMA) or oracle["seq"] != index:
            report.fail("prefix", "step_schema")
            continue
        oracle_steps.append(oracle)
        capture = _load_descriptor(step["capture"], artifacts["prefix"].path.parent, "prefix.capture", report)
        semantic = _load_descriptor(step["semantic"], artifacts["prefix"].path.parent, "prefix.semantic", report)
        _load_descriptor(step["mapped"], artifacts["prefix"].path.parent, "prefix.mapped", report)
        if capture is None or semantic is None:
            continue
        capture_identities.append({
            "seq": index, "bytes": len(capture.data), "sha256": capture.sha256,
        })
        try:
            semantic_document = _parse_json(semantic.data)
        except (UnicodeError, ValueError):
            report.fail("prefix", "semantic_invalid")
            continue
        if (
            not isinstance(semantic_document, dict)
            or semantic_document.get("schema") != "captured-session-semantics-v2"
            or not isinstance(semantic_document.get("sources"), dict)
        ):
            report.fail("prefix", "semantic_invalid")
            continue
        evidence_descriptor = semantic_document.get("evidence")
        decoded = semantic_document["sources"].get("decoded")
        if (
            not isinstance(evidence_descriptor, dict)
            or evidence_descriptor.get("bytes") != len(capture.data)
            or evidence_descriptor.get("sha256") != capture.sha256
            or not isinstance(decoded, dict)
            or decoded.get("bytes") != len(artifacts["source"].data)
            or decoded.get("sha256") != artifacts["source"].sha256
        ):
            report.fail("prefix", "semantic_identity")
        _verify_program_descriptor(
            semantic_document.get("program"), artifacts["program"], "prefix", report,
        )
    for current, following in zip(oracle_steps, oracle_steps[1:]):
        if (
            current["next"]["pc"] is None
            or current["next"]["pc"] != following["entry"]["pc"]
            or current["next"]["inputKey"] != following["entry"]["inputKey"]
        ):
            report.fail("prefix", "chain_invalid")
    if oracle_steps and (
        oracle_steps[-1]["next"]["pc"] is not None
        or oracle_steps[-1]["next"]["inputKey"] != 211
    ):
        report.fail("prefix", "terminal_invalid")
    if oracle_steps != _literal_oracle_steps():
        report.fail("prefix", "oracle_identity")
    if report.blocked:
        return None

    replay_fields = {
        "schema", "mode", "continuous", "status", "prefix_status", "total", "passed",
        "fallback", "unfollowed", "throwing", "failures", "static_fallbacks",
        "source_sha", "native_runner_sha256", "steps",
    }
    if not _exact(replay, replay_fields) or replay.get("schema") != "captured-prefix-native-replay-v2":
        report.fail("native_replay", "schema_invalid")
        return None
    expected_replay = {
        "mode": "captured-prefix", "continuous": False, "status": "PASS",
        "prefix_status": "full_match", "total": _PREFIX_STEPS, "passed": _PREFIX_STEPS,
        "fallback": False, "unfollowed": 0, "throwing": 0, "failures": 0,
        "static_fallbacks": 0, "source_sha": source_sha,
        "native_runner_sha256": runtime["native_runner"].sha256,
    }
    if (
        any(replay.get(key) != value for key, value in expected_replay.items())
        or not isinstance(replay["steps"], list)
        or len(replay["steps"]) != _PREFIX_STEPS
    ):
        report.fail("native_replay", "replay_invalid")
        return None

    entries: list[dict] = []
    replay_step_fields = {
        "seq", "actualEntry", "actualOpcode", "actualNext", "outcome", "failure",
        "exitStatus", "next_total", "next_truncated", "nativeReport",
    }
    for index, (oracle, step) in enumerate(zip(oracle_steps, replay["steps"])):
        if not _exact(step, replay_step_fields) or not isinstance(step.get("nativeReport"), dict):
            report.fail("native_replay", "step_schema")
            continue
        report_document = step["nativeReport"]
        required_report = {"entry", "decoder", "opcode", "next", "next_total", "next_truncated", "outcome", "failure"}
        if not required_report <= set(report_document):
            report.fail("native_replay", "step_schema")
            continue
        if (
            step["seq"] != index
            or step["actualEntry"] != oracle["entry"]
            or step["actualOpcode"] != oracle["opcode"]
            or step["actualNext"] != oracle["next"]
            or step["outcome"] != "proof"
            or step["failure"] is not None
            or step["exitStatus"] != 0
            or step["next_total"] != 1
            or step["next_truncated"] is not False
            or report_document["outcome"] != "proof"
            or report_document["failure"] is not None
            or report_document["next_truncated"] is not False
        ):
            report.fail("native_replay", "step_invalid")
            continue
        entry = report_document["entry"]
        decoder = report_document["decoder"]
        next_values = report_document["next"]
        if (
            not _exact(entry, {"pc", "input_key"})
            or not _exact(decoder, {"pc", "key"})
            or not isinstance(next_values, list)
            or type(entry.get("pc")) is not int
            or type(entry.get("input_key")) is not int
            or type(decoder.get("pc")) is not int
            or type(decoder.get("key")) is not int
        ):
            report.fail("native_replay", "step_schema")
            continue
        terminal = oracle["next"]["pc"] is None
        expected_next_total = 0 if terminal else 1
        if report_document["next_total"] != expected_next_total or len(next_values) != expected_next_total:
            report.fail("native_replay", "continuation_invalid")
            continue
        if not terminal:
            next_value = next_values[0]
            if (
                not _exact(next_value, {"pc", "key"})
                or next_value["pc"] != oracle["next"]["pc"]
                or next_value["key"] != oracle["next"]["inputKey"]
            ):
                report.fail("native_replay", "continuation_invalid")
                continue
        captured = {
            "pc": oracle["entry"]["pc"],
            "input_key": oracle["entry"]["inputKey"],
            "decoder_pc": oracle["decoderPost"]["pc"],
            "decoder_input_key": oracle["decoderPost"]["inputKey"],
            "opcode": oracle["opcode"],
            "normal_next_pc": oracle["next"]["pc"],
            "normal_next_input_key": oracle["next"]["inputKey"],
            "continuation": "Return" if terminal else "Next",
        }
        native = {
            "pc": entry["pc"],
            "input_key": entry["input_key"],
            "decoder_pc": decoder["pc"],
            "decoder_input_key": decoder["key"],
            "opcode": report_document["opcode"],
            "normal_next_pc": oracle["next"]["pc"],
            "normal_next_input_key": oracle["next"]["inputKey"],
            "continuation": "Return" if terminal else "Next",
        }
        if native != captured:
            report.fail("native_replay", "oracle_mismatch")
            continue
        entries.append({
            "seq": index, "captured": captured, "native": native,
            "next_total": step["next_total"], "next_truncated": step["next_truncated"],
            "outcome": step["outcome"],
        })

    differential_fields = {
        "schema", "verdict", "source_sha", "source_sha256", "program_sha256",
        "oracle_sha256", "native_replay_sha256", "native_runner_sha256",
    }
    if not _exact(differential, differential_fields) or differential.get("schema") != "captured-prefix-differential-evidence/v1":
        report.fail("differential", "schema_invalid")
    else:
        expected = {
            "verdict": "MATCH", "source_sha": source_sha,
            "source_sha256": artifacts["source"].sha256,
            "program_sha256": artifacts["program"].sha256,
            "oracle_sha256": artifacts["prefix"].sha256,
            "native_replay_sha256": artifacts["native_replay"].sha256,
            "native_runner_sha256": runtime["native_runner"].sha256,
        }
        if any(differential.get(key) != value for key, value in expected.items()):
            report.fail("differential", "identity_mismatch")
    if report.blocked:
        return None
    capture_sha256 = hashlib.sha256(_json_bytes(capture_identities)).hexdigest()
    return oracle_steps, entries, capture_sha256


def _proof_envelope(
    name: str,
    document: Any,
    artifacts: dict[str, _Artifact],
    extra_fields: set[str] | None = None,
) -> dict[str, Any] | None:
    fields = {"schema", "source_sha256", "program_sha256", "native_replay_sha256", "proof"}
    fields |= extra_fields or set()
    if not _exact(document, fields) or document.get("schema") != _PROOF_SCHEMAS[name]:
        return None
    if (
        document["source_sha256"] != artifacts["source"].sha256
        or document["program_sha256"] != artifacts["program"].sha256
        or document["native_replay_sha256"] != artifacts["native_replay"].sha256
        or not isinstance(document["proof"], dict)
    ):
        return None
    return document


def _output_fields(name: str) -> set[str]:
    schema = canary._DOCUMENT_SCHEMAS[_OUTPUT_NAMES[name]]
    fields = set(schema) - set(canary._IDENTITY_SCHEMA) - {"status"}
    if name == "profile_preflight":
        # These four document-level proofs intentionally repeat common identities.
        fields |= {
            "profile_digest", "native_build_sha256", "native_runner_sha256", "wheel_sha256",
        }
    return fields


def _proof_output(name: str, envelope: dict[str, Any]) -> dict[str, Any]:
    proof = envelope["proof"]
    extras = _EXTRA_PROOF_FIELDS.get(name, set())
    return {key: value for key, value in proof.items() if key not in extras}


def _proofs(
    documents: dict[str, Any],
    artifacts: dict[str, _Artifact],
    runtime: dict[str, _Artifact],
    report: _Report,
) -> dict[str, dict[str, Any]]:
    envelopes: dict[str, dict[str, Any]] = {}
    extras = {
        "installation": {"initial_call"},
        "payload_codec": {"selection", "oracle"},
        "profile_preflight": {
            "profile_sha256", "clean_frame_sha256", "native_build_sha256",
            "native_runner_sha256", "wheel_sha256",
        },
        "loopback": {"transport"},
        "acceptance": {"harness"},
    }
    for name in _PROOF_SCHEMAS:
        envelope = _proof_envelope(name, documents[name], artifacts, extras.get(name))
        if envelope is None:
            report.fail(name, "proof_envelope_invalid")
        else:
            envelopes[name] = envelope
    if report.blocked:
        return {}

    initial_call = {
        "binder": "CapturedInitializeKey", "unique": True, "exact_source_span": True,
        "program_literal": True, "source_sha256": artifacts["source"].sha256,
        "program_sha256": artifacts["program"].sha256,
    }
    if envelopes["installation"]["initial_call"] != initial_call:
        report.fail("installation", "initial_call_invalid")
    probes = documents["installation"]["proof"].get("probe_contract")
    if isinstance(probes, list):
        for probe in probes:
            if not isinstance(probe, dict) or not isinstance(probe.get("name"), str):
                continue
            expected_independent = probe["name"].startswith("independent_")
            if probe.get("independent_instance") is not expected_independent:
                report.fail("installation", "probe_independence")

    selection = {
        "runner_count": 1, "initial_program_count": 1, "encoder_count": 1,
        "payload_template_count": 1, "send_anchor_bound": True,
    }
    oracle = {
        "same_capture": True, "ordered_fields": True, "evaluated_values": True,
        "write_order": True, "types": True, "omissions": True, "overwrites": True,
        "getters": True, "callbacks": True, "changed_inputs": True,
    }
    payload_oracle_claim = envelopes["payload_codec"]["oracle"]
    if (
        envelopes["payload_codec"]["selection"] != selection
        or not isinstance(payload_oracle_claim, dict)
        or any(payload_oracle_claim.get(key) != value for key, value in oracle.items())
    ):
        report.fail("payload_codec", "payload_oracle_invalid")

    transport = {
        "payload_source": "captured-prepared-session", "encoder": "SessionEncoder",
        "call": "Channel::submit", "response": "captured-2xx-masked-base64",
        "independent_body_oracle": True, "independent_response_oracle": True,
    }
    transport_claim = envelopes["loopback"]["transport"]
    if (
        not isinstance(transport_claim, dict)
        or any(transport_claim.get(key) != value for key, value in transport.items())
    ):
        report.fail("loopback", "transport_provenance_invalid")

    harness = {
        "unified": True, "raw_sink": False, "body_discarding": True,
        "current_cookie_jar": True, "same_client_get": True, "independent_control": True,
        "stale_evidence_rejected": True, "nonzero_on_failure": True,
    }
    if envelopes["acceptance"]["harness"] != harness:
        report.fail("acceptance", "acceptance_provenance_invalid")

    preflight = envelopes["profile_preflight"]
    expected_preflight_hashes = {
        "profile_sha256": runtime["profile"].sha256,
        "clean_frame_sha256": artifacts["clean_frame"].sha256,
        "native_build_sha256": runtime["native_build"].sha256,
        "native_runner_sha256": runtime["native_runner"].sha256,
        "wheel_sha256": runtime["wheel"].sha256,
    }
    if any(preflight.get(key) != value for key, value in expected_preflight_hashes.items()):
        report.fail("profile_preflight", "native_identity")

    outputs = {name: _proof_output(name, envelope) for name, envelope in envelopes.items()}
    listing_proof = documents["listing"]["proof"]
    if (
        type(listing_proof.get("instructions_total")) is not int
        or listing_proof["instructions_total"] < _PREFIX_STEPS + 1
        or listing_proof.get("initialization_instructions") != _PREFIX_STEPS
    ):
        report.fail("listing", "instruction_count")
    for field in _ZERO_LISTING_FIELDS:
        if documents["listing"]["proof"].get(field) != 0:
            report.fail("listing", "failure_counters")
    preflight_proof = documents["profile_preflight"]["proof"]
    for field in ("same_intended_identity", "native_deserialization", "inverse_properties"):
        if preflight_proof.get(field) is not True:
            report.fail("profile_preflight", "profile_proof_invalid")
    outputs["profile_preflight"].update({
        "profile_digest": runtime["profile"].sha256,
        "native_build_sha256": runtime["native_build"].sha256,
        "native_runner_sha256": runtime["native_runner"].sha256,
        "wheel_sha256": runtime["wheel"].sha256,
    })
    for name, output in outputs.items():
        if set(output) != _output_fields(name):
            report.fail(name, "proof_schema_invalid")
    return outputs


def _clean_frame_document(
    clean_document: Any,
    clean_evidence: Any,
    profile_document: Any,
    profile: _Artifact,
    clean: _Artifact,
    report: _Report,
) -> dict[str, Any] | None:
    try:
        validation = validate_clean_frame(clean_document)
    except (TypeError, ValueError):
        report.fail("clean_frame", "schema_invalid")
        return None
    if any(validation["counts"][root] == 0 for root in ("window", "navigator", "document")):
        report.fail("clean_frame", "required_roots")
        return None
    evidence_fields = {
        "schema", "captured_at", "engine", "browser_version", "mode", "entry_url",
        "network_navigation", "iframe", "validation", "profile_sha256",
        "production_identity_claim", "cookie_policy",
    }
    if not _exact(clean_evidence, evidence_fields) or clean_evidence.get("schema") != "jsd-clean-frame-evidence/v1":
        report.fail("clean_frame_evidence", "schema_invalid")
        return None
    iframe_fields = {
        "counts", "duplicateCount", "readErrorCount", "truncatedCount", "navigatorAlias",
        "frameURL", "cookieValueRead",
    }
    iframe = clean_evidence.get("iframe")
    if not _exact(iframe, iframe_fields):
        report.fail("clean_frame_evidence", "capture_invalid")
        return None
    if (
        clean_evidence["engine"] != "safari"
        or clean_evidence["browser_version"] != "26.6.3"
        or clean_evidence["production_identity_claim"] is not True
        or clean_evidence["mode"] != "headless"
        or clean_evidence["entry_url"] != "about:blank"
        or clean_evidence["network_navigation"] is not False
        or clean_evidence["cookie_policy"] != "no-cookie-read"
        or clean_evidence["profile_sha256"] != clean.sha256
        or clean_evidence["validation"] != validation
        or iframe["counts"] != validation["counts"]
        or iframe["duplicateCount"] != 0
        or iframe["readErrorCount"] != 0
        or iframe["truncatedCount"] != 0
        or iframe["navigatorAlias"] is not True
        or iframe["frameURL"] != "about:blank"
        or iframe["cookieValueRead"] is not False
        or not isinstance(clean_evidence["captured_at"], str)
    ):
        report.fail("clean_frame_evidence", "capture_invalid")
        return None
    if not isinstance(profile_document, dict):
        report.fail("profile_preflight", "inline_frame_mismatch")
        return None
    transport = profile_document.get("transport")
    headers = transport.get("headers") if isinstance(transport, dict) else None
    if (
        profile_document.get("engine") != "webkit"
        or not isinstance(transport, dict)
        or transport.get("profile") != "safari_ios_26.2"
        or transport.get("platform") != "ios"
        or not isinstance(headers, dict)
        or headers.get("User-Agent") != _SAFARI_USER_AGENT
        or clean_document["properties"].get("n.userAgent") != {"string": _SAFARI_USER_AGENT}
    ):
        report.fail("profile_preflight", "safari_identity")
        return None
    if profile_document.get("jsd_clean_frame") != clean_document:
        report.fail("profile_preflight", "inline_frame_mismatch")
        return None
    note = profile_document.get("jsd_profile_note")
    if not isinstance(note, str) or "headless" not in note:
        report.fail("profile_preflight", "headless_provenance")
        return None
    return {
        "inline": True,
        "headless_provenance": True,
        "schema_valid": True,
        "profile_digest": profile.sha256,
        "capture_mode": "headless",
        "window_root": validation["counts"]["window"] > 0,
        "navigator_root": validation["counts"]["navigator"] > 0,
        "document_root": validation["counts"]["document"] > 0,
        "cookie_placeholder": clean_document["properties"].get("d.cookie") == {"string": ""},
        "path_to_typed_values": True,
    }


def _independent_evidence(
    documents: dict[str, Any],
    artifacts: dict[str, _Artifact],
    runtime: dict[str, _Artifact],
    report: _Report,
) -> None:
    """Bind producer claims to explicit, separately supplied private artifacts."""
    if report.blocked:
        return
    oracle = documents["payload_oracle"]
    oracle_fields = {
        "schema", "source_sha256", "program_sha256", "capture_sha256", "producer",
        "implementation", "ordered_fields_sha256", "evaluated_values_sha256",
        "write_order_sha256", "plaintext",
    }
    payload_claim = documents["payload_codec"].get("oracle", {})
    if not _exact(oracle, oracle_fields) or oracle.get("schema") != "independent-payload-oracle/v1":
        report.fail("payload_oracle", "schema_invalid")
    elif (
        oracle["source_sha256"] != artifacts["source"].sha256
        or oracle["program_sha256"] != artifacts["program"].sha256
        or oracle["capture_sha256"] != artifacts["prefix"].sha256
        or oracle["producer"] != "independent-reference-evaluator"
        or oracle["implementation"] != "independent-reference-v1"
    ):
        report.fail("payload_oracle", "provenance_invalid")
    else:
        reference = _load_descriptor(
            oracle["plaintext"], artifacts["payload_oracle"].path.parent,
            "payload_oracle.plaintext", report,
        )
        if reference is None:
            return
        production = artifacts["production_plaintext"]
        if production.data != reference.data:
            report.fail("payload_codec", "plaintext_mismatch")
        expected_claim = {
            "artifact_sha256": artifacts["payload_oracle"].sha256,
            "plaintext_sha256": reference.sha256,
            "production_plaintext_sha256": production.sha256,
            "ordered_fields_sha256": oracle["ordered_fields_sha256"],
            "evaluated_values_sha256": oracle["evaluated_values_sha256"],
            "write_order_sha256": oracle["write_order_sha256"],
        }
        if any(payload_claim.get(key) != value for key, value in expected_claim.items()):
            report.fail("payload_codec", "payload_oracle_identity")
        proof = documents["payload_codec"]["proof"]
        for key in ("ordered_fields", "evaluated_values", "write_order"):
            if proof.get(f"{key}_sha256") != proof.get(f"oracle_{key}_sha256"):
                report.fail("payload_codec", "payload_oracle_identity")

    if report.blocked:
        return
    wire = documents["wire_oracle"]
    wire_fields = {
        "schema", "source_sha256", "program_sha256", "capture_sha256", "producer",
        "implementation", "ray", "request", "response",
    }
    if not _exact(wire, wire_fields) or wire.get("schema") != "independent-wire-oracle/v1":
        report.fail("wire_oracle", "schema_invalid")
        return
    if (
        wire["source_sha256"] != artifacts["source"].sha256
        or wire["program_sha256"] != artifacts["program"].sha256
        or wire["capture_sha256"] != artifacts["prefix"].sha256
        or wire["producer"] != "independent-reference-wire"
        or wire["implementation"] != "independent-wire-v1"
        or not isinstance(wire["ray"], str)
        or not wire["ray"].isascii()
        or not wire["ray"]
    ):
        report.fail("wire_oracle", "provenance_invalid")
        return
    for key, name in (("request", "raw_request"), ("response", "raw_response")):
        descriptor = wire[key]
        artifact = artifacts[name]
        if (
            not isinstance(descriptor, dict)
            or descriptor.get("bytes") != len(artifact.data)
            or descriptor.get("sha256") != artifact.sha256
        ):
            report.fail("wire_oracle", "wire_identity")
    production_wire = documents["production_wire"]
    if (
        not _exact(production_wire, {"schema", "implementation", "request", "response"})
        or production_wire.get("schema") != "captured-production-wire/v1"
        or production_wire.get("implementation") != "SessionEncoder+Channel::submit"
    ):
        report.fail("production_wire", "schema_invalid")
    else:
        for key, name in (("request", "raw_request"), ("response", "raw_response")):
            reference = _load_descriptor(
                production_wire[key], artifacts["production_wire"].path.parent,
                f"production_wire.{key}", report,
            )
            if reference is not None and reference.data != artifacts[name].data:
                report.fail("production_wire", "wire_mismatch")
    if report.blocked:
        return
    transport = documents["loopback"].get("transport", {})
    expected_transport = {
        "wire_oracle_sha256": artifacts["wire_oracle"].sha256,
        "production_wire_sha256": artifacts["production_wire"].sha256,
        "raw_request_sha256": artifacts["raw_request"].sha256,
        "raw_response_sha256": artifacts["raw_response"].sha256,
    }
    if any(transport.get(key) != value for key, value in expected_transport.items()):
        report.fail("loopback", "transport_provenance_invalid")
    loopback = documents["loopback"]["proof"]
    if (
        loopback.get("body_sha256") != artifacts["raw_request"].sha256
        or loopback.get("expected_body_sha256") != artifacts["raw_request"].sha256
        or loopback.get("response_program_sha256") != artifacts["stage2_program"].sha256
        or loopback.get("expected_response_program_sha256") != artifacts["stage2_program"].sha256
        or loopback.get("content_length") != len(artifacts["raw_response"].data)
        or loopback.get("body_bytes") != len(artifacts["raw_response"].data)
        or not 200 <= loopback.get("response_status", 0) < 300
        or documents["payload_codec"]["proof"].get("raw_envelope_sha256")
        != artifacts["raw_request"].sha256
    ):
        report.fail("loopback", "wire_identity")
    try:
        mask = 32
        for byte in (wire["ray"] + "_0").encode("ascii"):
            mask ^= byte
        outer = base64.b64decode(artifacts["raw_response"].data, validate=True)
        inner = bytes(
            (byte - mask - index % 65535) % 255 for index, byte in enumerate(outer)
        )
        response_program = base64.b64decode(inner, validate=True)
    except (ValueError, UnicodeError, binascii.Error):
        report.fail("wire_oracle", "response_decode_invalid")
        return
    if response_program != artifacts["stage2_program"].data:
        report.fail("stage2", "response_program_mismatch")

    if report.blocked:
        return
    stage2 = documents["stage2"]
    stage2_fields = {
        "schema", "source_sha256", "response_program_sha256",
        "response_program_fnv1a64", "listing",
    }
    listing_fields = {
        "source_matched", "instructions", "functions", "failures_total", "past_end",
        "undecoded", "no_handler", "faults", "too_many_paths", "depth_limited",
        "unfollowed", "throwing",
    }
    listing = stage2.get("listing") if isinstance(stage2, dict) else None
    if not _exact(stage2, stage2_fields) or stage2.get("schema") != "captured-stage2-evidence/v1":
        report.fail("stage2", "schema_invalid")
    elif not _exact(listing, listing_fields):
        report.fail("stage2", "listing_schema_invalid")
    elif (
        stage2["source_sha256"] != artifacts["source"].sha256
        or stage2["response_program_sha256"] != artifacts["stage2_program"].sha256
        or stage2["response_program_fnv1a64"] != _fnv1a64(artifacts["stage2_program"].data)
        or listing["source_matched"] is not True
        or not isinstance(listing["instructions"], list)
        or not listing["instructions"]
        or any(
            not _exact(instruction, {"pc", "input_key", "opcode", "path", "next_pc"})
            or any(type(instruction[key]) is not int or instruction[key] < 0
                   for key in ("pc", "input_key", "opcode", "path"))
            or (instruction["next_pc"] is not None and (
                type(instruction["next_pc"]) is not int or instruction["next_pc"] < 0
            ))
            for instruction in listing["instructions"]
        )
        or not isinstance(listing["functions"], list)
        or not listing["functions"]
        or any(
            not _exact(function, {"entry_pc", "entry_key", "instruction_indices"})
            or type(function["entry_pc"]) is not int
            or type(function["entry_key"]) is not int
            or not isinstance(function["instruction_indices"], list)
            or not function["instruction_indices"]
            or any(
                type(index) is not int or not 0 <= index < len(listing["instructions"])
                for index in function["instruction_indices"]
            )
            for function in listing["functions"]
        )
        or any(listing[field] != 0 for field in listing_fields - {
            "source_matched", "instructions", "functions",
        })
    ):
        report.fail("stage2", "source_matched_listing_required")

    if report.blocked:
        return
    verification = documents["native_verification"]
    verification_fields = {
        "schema", "producer", "clean_frame_sha256", "profile_sha256",
        "native_build_sha256", "native_runner_sha256", "wheel_sha256",
        "clean_frame", "preflight",
    }
    clean_checks = {
        "schema_valid": True, "required_roots": True, "inline_frame": True,
        "headless": True, "about_blank": True, "network_navigation": False,
        "cookie_value_read": False,
    }
    preflight_checks = {
        "native_deserialization": True, "packaged_profile_matches": True,
        "installed_profile_matches": True, "wheel_profile_matches": True,
        "wheel_native_matches": True, "native_only": True,
    }
    expected_hashes = {
        "clean_frame_sha256": artifacts["clean_frame"].sha256,
        "profile_sha256": runtime["profile"].sha256,
        "native_build_sha256": runtime["native_build"].sha256,
        "native_runner_sha256": runtime["native_runner"].sha256,
        "wheel_sha256": runtime["wheel"].sha256,
    }
    if not _exact(verification, verification_fields) or verification.get("schema") != "native-safari-verification/v1":
        report.fail("native_verification", "schema_invalid")
    elif (
        verification["producer"] != "independent-native-verifier"
        or verification["clean_frame"] != clean_checks
        or verification["preflight"] != preflight_checks
    ):
        report.fail("native_verification", "verification_invalid")
    else:
        if any(verification.get(key) != value for key, value in expected_hashes.items()):
            report.fail("native_verification", "native_identity")
    if report.blocked:
        return
    execution = documents["native_execution"]
    execution_fields = {
        "schema", "runner", "native_api", "native_build_sha256", "native_runner_sha256",
        "wheel_sha256", "profile_sha256", "clean_frame_sha256", "exit_status",
        "from_json_result", "has_jsd_clean_frame_result", "packaged_profile_result",
        "installed_profile_result", "wheel_profile_result", "wheel_native_result",
    }
    if not _exact(execution, execution_fields) or execution.get("schema") != "native-safari-execution-record/v1":
        report.fail("native_execution", "schema_invalid")
    elif (
        execution["runner"] != "independent-native-harness"
        or execution["native_api"] != "Browser.from_json+has_jsd_clean_frame"
        or execution["exit_status"] != 0
        or execution["from_json_result"] != "success"
        or execution["has_jsd_clean_frame_result"] is not True
        or any(execution[field] != "exact_match" for field in (
            "packaged_profile_result", "installed_profile_result",
            "wheel_profile_result", "wheel_native_result",
        ))
    ):
        report.fail("native_execution", "execution_invalid")
    elif any(execution.get(key) != value for key, value in expected_hashes.items()):
        report.fail("native_execution", "native_identity")


def _assemble(path: Path) -> tuple[dict[str, dict[str, Any]] | None, dict[str, Any]]:
    report = _Report()
    artifacts = _read_request(path, report)
    if artifacts is None:
        return None, report.result()
    documents = _documents(artifacts, report)
    if report.blocked:
        return None, report.result()
    source_control = _source_identity(documents["source_control"], report)
    runtime_document = documents["runtime"]
    runtime = _load_runtime(runtime_document, artifacts["runtime"].path.parent, report)
    if source_control is None or runtime is None:
        return None, report.result()
    if (
        runtime_document["head_sha"] != source_control["source_sha"]
        or runtime_document["native_only"] is not True
        or runtime_document["has_jsd_clean_frame"] is not True
    ):
        report.fail("runtime", "attestation_invalid")
    if runtime["profile"].data != runtime["packaged_profile"].data or runtime["profile"].data != runtime["installed_profile"].data:
        report.fail("runtime", "profile_identity")
    try:
        with zipfile.ZipFile(io.BytesIO(runtime["wheel"].data)) as wheel:
            profile_members = [
                name for name in wheel.namelist()
                if name == "cfsolve_auto_native/profiles/safari-26-ios.json"
            ]
            binary_members = [
                name for name in wheel.namelist()
                if name.startswith("cfsolve_auto_native/_native") and name.endswith((".pyd", ".so"))
            ]
            if len(profile_members) != 1 or len(binary_members) != 1:
                report.fail("runtime", "wheel_identity")
            else:
                if wheel.read(profile_members[0]) != runtime["profile"].data:
                    report.fail("runtime", "wheel_profile_mismatch")
                if wheel.read(binary_members[0]) != runtime["native_build"].data:
                    report.fail("runtime", "wheel_native_mismatch")
    except (OSError, ValueError, zipfile.BadZipFile):
        report.fail("runtime", "wheel_identity")
    if report.blocked:
        return None, report.result()

    replay = _prefix_and_replay(
        documents["prefix"], documents["native_replay"], documents["differential"],
        artifacts, runtime, source_control["source_sha"], report,
    )
    if replay is None:
        return None, report.result()
    oracle_steps, entries, capture_sha256 = replay
    outputs = _proofs(documents, artifacts, runtime, report)
    _independent_evidence(documents, artifacts, runtime, report)
    try:
        profile_document = _parse_json(runtime["profile"].data)
    except (UnicodeError, ValueError):
        profile_document = None
        report.fail("runtime", "profile_json_invalid")
    clean = _clean_frame_document(
        documents["clean_frame"], documents["clean_frame_evidence"], profile_document,
        runtime["profile"], artifacts["clean_frame"], report,
    )
    if report.blocked or clean is None:
        return None, report.result()

    identity = {
        "route": "/resources/js-protected",
        "head_sha": source_control["head_sha"],
        "source_sha": source_control["source_sha"],
        "source_sha256": artifacts["source"].sha256,
        "program_sha256": artifacts["program"].sha256,
        "capture_sha256": capture_sha256,
        "oracle_sha256": artifacts["prefix"].sha256,
        "native_build_sha256": runtime["native_build"].sha256,
        "native_runner_sha256": runtime["native_runner"].sha256,
        "full_ci_run_id": source_control["full_ci_run_id"],
        "full_ci_sha": source_control["full_ci_sha"],
        "profile_sha256": runtime["profile"].sha256,
        "wheel_sha256": runtime["wheel"].sha256,
    }
    result: dict[str, dict[str, Any]] = {
        "00-final-evidence-manifest.json": {
            **identity, "status": "PASS", "clean_tree": True, "reviewed": True,
            "full_ci_conclusion": "success", "prefix_steps": _PREFIX_STEPS,
            "program_bytes": len(artifacts["program"].data),
            "program_fnv1a64": _fnv1a64(artifacts["program"].data),
        },
        "01-captured-prefix.json": {
            **identity, "status": "PASS", "prefix_status": "full_match",
            "differential_verdict": "MATCH", "matched": _PREFIX_STEPS, "total": _PREFIX_STEPS,
            "fallback": False, "continuous": False, "unfollowed": 0, "throwing": 0,
            "failures": 0, "static_fallbacks": 0, "entries": entries, "oracle_steps": oracle_steps,
        },
        "05-safari-clean-frame.json": {**identity, "status": "PASS", **clean},
    }
    for name, output_name in _OUTPUT_NAMES.items():
        result[output_name] = {**identity, "status": "PASS", **outputs[name]}
    for name, document in result.items():
        if not canary._matches_schema(document, canary._DOCUMENT_SCHEMAS[name]) or not canary._safe_recursive(document):
            report.fail(name.removesuffix(".json"), "output_schema_invalid")
    if report.blocked:
        return None, report.result()
    return result, {"status": "READY"}


def _write_documents(directory: Path, documents: dict[str, dict[str, Any]]) -> None:
    for name in canary._OFFLINE_ARTIFACTS:
        (directory / name).write_bytes(_json_bytes(documents[name]) + b"\n")


def validate_bundle(
    directory: Path,
    *,
    expected_source_sha: str | None = None,
    runtime: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate with the canary's exact schema and all cross-artifact gates."""
    try:
        return canary.validate_offline_evidence(
            directory, expected_source_sha=expected_source_sha, runtime=runtime,
        )
    except (OSError, ValueError, TypeError):
        return {"status": "FAILED", "stage": "offline_evidence"}


def audit_request(
    path: Path, *, expected_source_sha: str | None = None,
) -> dict[str, Any]:
    """Fully audit a request without publishing or changing the requested output."""
    documents, status = _assemble(path)
    if documents is None:
        return status
    with tempfile.TemporaryDirectory(prefix="captured-evidence-audit-") as temporary:
        directory = Path(temporary)
        _write_documents(directory, documents)
        return validate_bundle(directory, expected_source_sha=expected_source_sha)


def build_bundle(
    request_path: Path,
    output_directory: Path,
    *,
    expected_source_sha: str | None = None,
) -> dict[str, Any]:
    """Atomically publish nine artifacts, or return BLOCKED without partial output."""
    documents, status = _assemble(request_path)
    if documents is None:
        return status
    if output_directory.exists():
        report = _Report()
        report.fail("output", "already_exists")
        return report.result()
    parent = output_directory.resolve().parent
    try:
        parent.mkdir(parents=True, exist_ok=True)
        staging = Path(tempfile.mkdtemp(prefix=f".{output_directory.name}.tmp-", dir=parent))
    except OSError:
        report = _Report()
        report.fail("output", "publication_failed")
        return report.result()
    try:
        _write_documents(staging, documents)
        result = validate_bundle(staging, expected_source_sha=expected_source_sha)
        if result.get("status") != "PASS":
            return {"status": "BLOCKED", "missing": [], "invalid": [{
                "artifact": result.get("stage", "offline_evidence"), "reason": "cross_gate_failed",
            }]}
        staging.rename(output_directory)
        return result
    except OSError:
        report = _Report()
        report.fail("output", "publication_failed")
        return report.result()
    finally:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--request", type=Path, help="captured-evidence-request/v1 JSON")
    parser.add_argument("--output", type=Path, help="new bundle directory; never overwritten")
    parser.add_argument("--audit-only", action="store_true", help="audit without publishing")
    parser.add_argument("--validate", type=Path, help="validate an existing bundle instead")
    parser.add_argument("--expected-source-sha", help="required reviewed 40-character Git SHA")
    arguments = parser.parse_args(argv)
    if arguments.validate is not None:
        result = validate_bundle(arguments.validate, expected_source_sha=arguments.expected_source_sha)
        print(json.dumps(result, sort_keys=True))
        return 0 if result.get("status") == "PASS" else 2
    if arguments.request is None:
        print(json.dumps({"status": "BLOCKED", "missing": ["request"], "invalid": []}))
        return 2
    if arguments.audit_only:
        result = audit_request(
            arguments.request, expected_source_sha=arguments.expected_source_sha,
        )
    else:
        if arguments.output is None:
            print(json.dumps({"status": "BLOCKED", "missing": ["output"], "invalid": []}))
            return 2
        result = build_bundle(
            arguments.request, arguments.output,
            expected_source_sha=arguments.expected_source_sha,
        )
    print(json.dumps(result, sort_keys=True))
    return 0 if result.get("status") == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
