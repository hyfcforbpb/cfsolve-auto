"""Tests for the real-artifact 00–07 evidence bundle builder.

All files here are hermetic test fixtures. They never constitute real target evidence and
are written only below pytest's temporary directory.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import zipfile

import pytest

from tools.profile_lab import native_buytea_canary as canary
from tools.profile_lab import captured_evidence as evidence


GIT_SHA = "a" * 40
ROUTE = "/resources/js-protected"
SAFARI_UA = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) "
    "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.6.3 Mobile/15E148 Safari/604.1"
)
STEP_VALUES = (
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
REQUIRED_INPUTS = {
    "source", "program", "source_control", "runtime", "prefix", "native_replay",
    "differential", "listing", "installation", "payload_codec", "clean_frame",
    "clean_frame_evidence", "profile_preflight", "loopback", "acceptance",
    "payload_oracle", "wire_oracle", "raw_request", "raw_response",
    "stage2_program", "stage2", "native_verification", "native_execution",
    "production_plaintext", "production_wire",
}


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _fnv(data: bytes) -> int:
    value = 0xCBF29CE484222325
    for byte in data:
        value ^= byte
        value = (value * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return value


def _json_bytes(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


class Fixture:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.root.mkdir(parents=True)
        self.values: dict[str, dict] = {}
        self.descriptors: dict[str, dict] = {}

    def put(self, name: str, data: bytes) -> dict:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return {"path": name, "bytes": len(data), "sha256": _sha(data)}

    def json(self, name: str, value: dict) -> dict:
        self.values[name] = value
        self.descriptors[name] = self.put(f"{name}.json", _json_bytes(value))
        return self.descriptors[name]

    def rewrite(self, name: str, value: dict) -> None:
        self.values[name] = value
        self.descriptors[name] = self.put(f"{name}.json", _json_bytes(value))
        if (self.root / "request.json").exists():
            self.put_request({"schema": "captured-evidence-request/v1", "artifacts": self.descriptors})

    def put_request(self, request: dict) -> None:
        (self.root / "request.json").write_bytes(_json_bytes(request))


def _oracle_steps() -> list[dict]:
    return [
        {
            "seq": seq,
            "entry": {"pc": pc, "inputKey": key},
            "decoderPost": {"pc": decoder_pc, "inputKey": decoder_key},
            "opcode": opcode,
            "next": {"pc": next_pc, "inputKey": next_key},
            "captured": True,
        }
        for seq, (pc, key, decoder_pc, decoder_key, opcode, next_pc, next_key) in enumerate(STEP_VALUES)
    ]


def _proof_fields() -> dict[str, dict]:
    digest = "b" * 64
    probes = [
        {
            "name": name,
            "input_bytes": 32,
            "output_bytes": 32,
            "output_sha256": digest,
            "xor_consistent": True,
            "deterministic": True,
            "independent_instance": name.startswith("independent_"),
        }
        for name in canary._PROBE_NAMES
    ]
    vectors = [
        {"name": name, "native_sha256": digest, "independent_sha256": digest}
        for name in canary._CODEC_NAMES
    ]
    return {
        "listing": {
            "full_listing_ready": True,
            "instructions_total": 14,
            "failures_total": 0,
            "past_end": 0,
            "undecoded": 0,
            "no_handler": 0,
            "faults": 0,
            "too_many_paths": 0,
            "depth_limited": 0,
            "unfollowed": 0,
            "throwing": 0,
            "static_find_calls": 0,
            "static_machine_calls": 0,
            "static_entry_retries": 0,
            "root_pc": 0,
            "root_input_key": 211,
            "root_opcode": 182,
            "initialization_instructions": 13,
        },
        "installation": {
            "built_target": True,
            "prepared_session": True,
            "factory_binding_count": 1,
            "factory_source_sha256": "b" * 64,
            "call_result_sha256": "c" * 64,
            "target_sink_sha256": "d" * 64,
            "probe_contract": probes,
            "same_instance_deterministic": True,
            "independent_instance_deterministic": True,
            "zero_probe_halves_equal": True,
            "secret_bytes": 16,
            "bounded_factory_execution": True,
            "static_fallbacks": 0,
            "program_bytes": 6,
            "program_fnv1a64": _fnv(b"\x00\x01\x02\x03\x04\x05"),
        },
        "payload_codec": {
            "ordered_field_count": 4,
            "ordered_fields_sha256": "a" * 64,
            "oracle_ordered_fields_sha256": "a" * 64,
            "evaluated_values_sha256": "b" * 64,
            "oracle_evaluated_values_sha256": "b" * 64,
            "write_order_sha256": "c" * 64,
            "oracle_write_order_sha256": "c" * 64,
            "codec_vectors": vectors,
            "fresh_seed": True,
            "send_anchor_bound": True,
            "origin": "Page",
            "stage": "Orchestrator",
            "wire": "Raw",
            "raw_envelope_sha256": "7" * 64,
        },
        "profile_preflight": {
            "has_jsd_clean_frame": True,
            "packaged_profile_digest_matches": True,
            "native_only": True,
            "same_intended_identity": True,
            "native_deserialization": True,
            "inverse_properties": True,
        },
        "loopback": {
            "request_count": 1,
            "retry_count": 0,
            "origin": "Page",
            "stage": "Orchestrator",
            "wire": "Raw",
            "content_type": "application/octet-stream",
            "response_status": 200,
            "content_length": 32,
            "body_bytes": 32,
            "body_sha256": "7" * 64,
            "expected_body_sha256": "7" * 64,
            "response_program_sha256": "9" * 64,
            "expected_response_program_sha256": "9" * 64,
            "origin_header": "same-origin",
            "referer_header": "page",
            "cf_chl_header": "present-redacted",
            "header_order": "orchestrator_raw_post",
        },
        "acceptance": {
            "stale_cookie_rejected": True,
            "missing_freshness_rejected": True,
            "wrong_wire_encoding_rejected": True,
            "absent_negative_control_rejected": True,
            "all_predicates": True,
            "failed_tests": 0,
            "tests_passed": 201,
            "cases": list(canary._EXPECTED_CASES),
        },
    }


def _envelope(schema: str, proof: dict, source_hash: str, program_hash: str, replay_hash: str) -> dict:
    return {
        "schema": schema,
        "source_sha256": source_hash,
        "program_sha256": program_hash,
        "native_replay_sha256": replay_hash,
        "proof": proof,
    }


def _fixture(tmp_path: Path, *, safari_ua: str = SAFARI_UA) -> Fixture:
    fixture = Fixture(tmp_path / "inputs")
    source = b"real decoded source fixture"
    program = b"\x00\x01\x02\x03\x04\x05"
    native_build = b"native build fixture"
    native_runner = b"native replay runner fixture"
    fixture.descriptors["source"] = fixture.put("decoded.js", source)
    fixture.descriptors["program"] = fixture.put("program.bin", program)
    source_hash = _sha(source)
    program_hash = _sha(program)
    runner_hash = _sha(native_runner)

    fixture.json("source_control", {
        "schema": "source-control-evidence/v1",
        "head_sha": GIT_SHA,
        "source_sha": GIT_SHA,
        "clean_tree": True,
        "reviewed": True,
        "full_ci_run_id": 51273525229,
        "full_ci_sha": GIT_SHA,
        "full_ci_conclusion": "success",
    })

    clean = {"properties": {
        "window": "object",
        "n.userAgent": {"string": safari_ua},
        "d.title": {"string": ""},
        "d.cookie": {"string": ""},
    }}
    profile = {
        "profile_name": "safari-26-ios",
        "engine": "webkit",
        "transport": {
            "profile": "safari_ios_26.2",
            "platform": "ios",
            "headers": {"User-Agent": safari_ua},
        },
        "jsd_clean_frame": clean,
        "jsd_profile_note": "native Safari headless contract fixture",
    }
    profile_bytes = _json_bytes(profile)
    fixture.descriptors["clean_frame"] = fixture.put("clean-frame.json", _json_bytes(clean))
    fixture.json("clean_frame_evidence", {
        "schema": "jsd-clean-frame-evidence/v1",
        "captured_at": "2026-12-23T00:00:00+00:00",
        # Hermetic producer-contract fixture only, not evidence of a real capture.
        "engine": "safari",
        "browser_version": "26.6.3",
        "mode": "headless",
        "entry_url": "about:blank",
        "network_navigation": False,
        "iframe": {
            "counts": {"window": 1, "navigator": 1, "document": 2},
            "duplicateCount": 0,
            "readErrorCount": 0,
            "truncatedCount": 0,
            "navigatorAlias": True,
            "frameURL": "about:blank",
            "cookieValueRead": False,
        },
        "validation": {
            "property_count": 4,
            "counts": {"window": 1, "navigator": 1, "document": 2},
            "webdriver": False,
            "cookie_value_recorded": False,
        },
        "profile_sha256": _sha(_json_bytes(clean)),
        "production_identity_claim": True,
        "cookie_policy": "no-cookie-read",
    })

    build_descriptor = fixture.put("native.pyd", native_build)
    runner_descriptor = fixture.put("captured_replay.exe", native_runner)
    profile_descriptor = fixture.put("profiles/safari-26-ios.json", profile_bytes)
    packaged_descriptor = fixture.put("package/safari-26-ios.json", profile_bytes)
    installed_descriptor = fixture.put("installed/safari-26-ios.json", profile_bytes)
    wheel_path = fixture.root / "native.whl"
    with zipfile.ZipFile(wheel_path, "w") as wheel:
        wheel.writestr("cfsolve_auto_native/_native.pyd", native_build)
        wheel.writestr("cfsolve_auto_native/profiles/safari-26-ios.json", profile_bytes)
    wheel_descriptor = fixture.put("native.whl", wheel_path.read_bytes())
    fixture.json("runtime", {
        "schema": "native-runtime-evidence/v1",
        "head_sha": GIT_SHA,
        "native_build": build_descriptor,
        "native_runner": runner_descriptor,
        "wheel": wheel_descriptor,
        "profile": profile_descriptor,
        "packaged_profile": packaged_descriptor,
        "installed_profile": installed_descriptor,
        "native_only": True,
        "has_jsd_clean_frame": True,
    })

    mapped_descriptor = fixture.put("mapped.json", b"{}")
    prefix_steps = []
    replay_steps = []
    for step in _oracle_steps():
        seq = step["seq"]
        capture_descriptor = fixture.put(f"capture-{seq}.json", _json_bytes({"seq": seq}))
        semantic = {
            "schema": "captured-session-semantics-v2",
            "evidence": capture_descriptor,
            "program": {
                **fixture.descriptors["program"],
                "fnv1a64": f"{_fnv(program):016x}",
            },
            "sources": {"decoded": fixture.descriptors["source"]},
        }
        semantic_descriptor = fixture.put(f"semantic-{seq}.json", _json_bytes(semantic))
        prefix_steps.append({
            **step,
            "capture": capture_descriptor,
            "semantic": semantic_descriptor,
            "mapped": mapped_descriptor,
        })
        next_report = [] if step["next"]["pc"] is None else [{
            "pc": step["next"]["pc"], "key": step["next"]["inputKey"],
        }]
        replay_steps.append({
            "seq": seq,
            "actualEntry": step["entry"],
            "actualOpcode": step["opcode"],
            "actualNext": step["next"],
            "outcome": "proof",
            "failure": None,
            "exitStatus": 0,
            "next_total": 1,
            "next_truncated": False,
            "nativeReport": {
                "entry": {"pc": step["entry"]["pc"], "input_key": step["entry"]["inputKey"]},
                "decoder": {"pc": step["decoderPost"]["pc"], "key": step["decoderPost"]["inputKey"]},
                "opcode": step["opcode"],
                "next": next_report,
                "next_total": len(next_report),
                "next_truncated": False,
                "outcome": "proof",
                "failure": None,
            },
        })
    fixture.json("prefix", {
        "schema": "captured-prefix-v1",
        "mode": "captured-prefix",
        "continuous": False,
        "requestedSteps": 13,
        "capturedSteps": 13,
        "complete": True,
        "sourceSha256": source_hash,
        "program": {
            **fixture.descriptors["program"],
            "fnv1a64": f"{_fnv(program):016x}",
        },
        "steps": prefix_steps,
        "errors": [],
    })
    fixture.json("native_replay", {
        "schema": "captured-prefix-native-replay-v2",
        "mode": "captured-prefix",
        "continuous": False,
        "status": "PASS",
        "prefix_status": "full_match",
        "total": 13,
        "passed": 13,
        "fallback": False,
        "unfollowed": 0,
        "throwing": 0,
        "failures": 0,
        "static_fallbacks": 0,
        "source_sha": GIT_SHA,
        "native_runner_sha256": runner_hash,
        "steps": replay_steps,
    })
    replay_hash = fixture.descriptors["native_replay"]["sha256"]
    fixture.json("payload_oracle", {
        "schema": "independent-payload-oracle/v1",
        "source_sha256": source_hash,
        "program_sha256": program_hash,
        "capture_sha256": fixture.descriptors["prefix"]["sha256"],
        "producer": "independent-reference-evaluator",
        "implementation": "independent-reference-v1",
        "ordered_fields_sha256": "a" * 64,
        "evaluated_values_sha256": "b" * 64,
        "write_order_sha256": "c" * 64,
        "plaintext": fixture.put("reference-plaintext.json", b'{"reference":true}'),
    })
    fixture.descriptors["production_plaintext"] = fixture.put(
        "production-plaintext.json", b'{"reference":true}',
    )
    raw_request = bytes.fromhex("77" * 32)
    response_program = b"independent response program fixture"
    ray = "loopback-ray"
    mask = 32
    for byte in (ray + "_0").encode("ascii"):
        mask ^= byte
    inner = base64.b64encode(response_program)
    masked = bytes((byte + mask + index % 65535) % 255 for index, byte in enumerate(inner))
    raw_response = base64.b64encode(masked)
    fixture.descriptors["raw_request"] = fixture.put("raw-request.bin", raw_request)
    fixture.descriptors["raw_response"] = fixture.put("raw-response.bin", raw_response)
    fixture.descriptors["stage2_program"] = fixture.put("stage2-program.bin", response_program)
    fixture.descriptors["production_wire"] = fixture.put("production-wire.json", _json_bytes({
        "schema": "captured-production-wire/v1",
        "implementation": "SessionEncoder+Channel::submit",
        "request": fixture.descriptors["raw_request"],
        "response": fixture.descriptors["raw_response"],
    }))
    fixture.json("wire_oracle", {
        "schema": "independent-wire-oracle/v1",
        "source_sha256": source_hash,
        "program_sha256": program_hash,
        "capture_sha256": fixture.descriptors["prefix"]["sha256"],
        "producer": "independent-reference-wire",
        "implementation": "independent-wire-v1",
        "ray": ray,
        "request": fixture.descriptors["raw_request"],
        "response": fixture.descriptors["raw_response"],
    })
    fixture.json("stage2", {
        "schema": "captured-stage2-evidence/v1",
        "source_sha256": source_hash,
        "response_program_sha256": _sha(response_program),
        "response_program_fnv1a64": _fnv(response_program),
        "listing": {
            "source_matched": True,
            "instructions": [
                {"pc": 0, "input_key": 211, "opcode": 182, "path": 0, "next_pc": 1},
                {"pc": 1, "input_key": 211, "opcode": 151, "path": 0, "next_pc": None},
            ],
            "functions": [{"entry_pc": 0, "entry_key": 211, "instruction_indices": [0, 1]}],
            "failures_total": 0,
            "past_end": 0,
            "undecoded": 0,
            "no_handler": 0,
            "faults": 0,
            "too_many_paths": 0,
            "depth_limited": 0,
            "unfollowed": 0,
            "throwing": 0,
        },
    })
    fixture.json("native_verification", {
        "schema": "native-safari-verification/v1",
        "producer": "independent-native-verifier",
        "clean_frame_sha256": _sha(_json_bytes(clean)),
        "profile_sha256": _sha(profile_bytes),
        "native_build_sha256": _sha(native_build),
        "native_runner_sha256": runner_hash,
        "wheel_sha256": _sha(wheel_path.read_bytes()),
        "clean_frame": {
            "schema_valid": True,
            "required_roots": True,
            "inline_frame": True,
            "headless": True,
            "about_blank": True,
            "network_navigation": False,
            "cookie_value_read": False,
        },
        "preflight": {
            "native_deserialization": True,
            "packaged_profile_matches": True,
            "installed_profile_matches": True,
            "wheel_profile_matches": True,
            "wheel_native_matches": True,
            "native_only": True,
        },
    })
    fixture.descriptors["native_execution"] = fixture.put("native-execution.json", _json_bytes({
        "schema": "native-safari-execution-record/v1",
        "runner": "independent-native-harness",
        "native_api": "Browser.from_json+has_jsd_clean_frame",
        "native_build_sha256": _sha(native_build),
        "native_runner_sha256": runner_hash,
        "wheel_sha256": _sha(wheel_path.read_bytes()),
        "profile_sha256": _sha(profile_bytes),
        "clean_frame_sha256": _sha(_json_bytes(clean)),
        "exit_status": 0,
        "from_json_result": "success",
        "has_jsd_clean_frame_result": True,
        "packaged_profile_result": "exact_match",
        "installed_profile_result": "exact_match",
        "wheel_profile_result": "exact_match",
        "wheel_native_result": "exact_match",
    }))
    fixture.json("differential", {
        "schema": "captured-prefix-differential-evidence/v1",
        "verdict": "MATCH",
        "source_sha": GIT_SHA,
        "source_sha256": source_hash,
        "program_sha256": program_hash,
        "oracle_sha256": fixture.descriptors["prefix"]["sha256"],
        "native_replay_sha256": replay_hash,
        "native_runner_sha256": runner_hash,
    })

    fields = _proof_fields()
    fixture.json("listing", _envelope(
        "captured-listing-evidence/v1", fields["listing"], source_hash, program_hash, replay_hash,
    ))
    installation = _envelope(
        "captured-installation-evidence/v1", fields["installation"], source_hash, program_hash, replay_hash,
    )
    installation["initial_call"] = {
        "binder": "CapturedInitializeKey",
        "unique": True,
        "exact_source_span": True,
        "program_literal": True,
        "source_sha256": source_hash,
        "program_sha256": program_hash,
    }
    fixture.rewrite("installation", installation)
    payload = _envelope(
        "captured-payload-codec-evidence/v1", fields["payload_codec"], source_hash, program_hash, replay_hash,
    )
    payload["selection"] = {
        "runner_count": 1,
        "initial_program_count": 1,
        "encoder_count": 1,
        "payload_template_count": 1,
        "send_anchor_bound": True,
    }
    payload["oracle"] = {
        "same_capture": True,
        "ordered_fields": True,
        "evaluated_values": True,
        "write_order": True,
        "types": True,
        "omissions": True,
        "overwrites": True,
        "getters": True,
        "callbacks": True,
        "changed_inputs": True,
        "ordered_fields_sha256": "a" * 64,
        "evaluated_values_sha256": "b" * 64,
        "write_order_sha256": "c" * 64,
        "artifact_sha256": fixture.descriptors["payload_oracle"]["sha256"],
        "plaintext_sha256": _sha(b'{"reference":true}'),
        "production_plaintext_sha256": _sha(b'{"reference":true}'),
    }
    fixture.rewrite("payload_codec", payload)
    preflight = _envelope(
        "safari-profile-preflight-evidence/v1", fields["profile_preflight"], source_hash, program_hash, replay_hash,
    )
    preflight["profile_sha256"] = _sha(profile_bytes)
    preflight["clean_frame_sha256"] = _sha(_json_bytes(clean))
    preflight["native_build_sha256"] = _sha(native_build)
    preflight["native_runner_sha256"] = runner_hash
    preflight["wheel_sha256"] = fixture.descriptors["runtime"] and _sha(wheel_path.read_bytes())
    fixture.rewrite("profile_preflight", preflight)
    loopback = _envelope(
        "captured-real-loopback-evidence/v1", fields["loopback"], source_hash, program_hash, replay_hash,
    )
    loopback["transport"] = {
        "payload_source": "captured-prepared-session",
        "encoder": "SessionEncoder",
        "call": "Channel::submit",
        "response": "captured-2xx-masked-base64",
        "independent_body_oracle": True,
        "independent_response_oracle": True,
        "wire_oracle_sha256": fixture.descriptors["wire_oracle"]["sha256"],
        "raw_request_sha256": _sha(raw_request),
        "raw_response_sha256": _sha(raw_response),
        "production_wire_sha256": fixture.descriptors["production_wire"]["sha256"],
    }
    loopback["proof"]["body_sha256"] = _sha(raw_request)
    loopback["proof"]["expected_body_sha256"] = _sha(raw_request)
    loopback["proof"]["response_program_sha256"] = _sha(response_program)
    loopback["proof"]["expected_response_program_sha256"] = _sha(response_program)
    loopback["proof"]["content_length"] = len(raw_response)
    loopback["proof"]["body_bytes"] = len(raw_response)
    fixture.rewrite("loopback", loopback)
    payload["proof"]["raw_envelope_sha256"] = _sha(raw_request)
    fixture.rewrite("payload_codec", payload)
    acceptance = _envelope(
        "native-acceptance-offline-evidence/v1", fields["acceptance"], source_hash, program_hash, replay_hash,
    )
    acceptance["harness"] = {
        "unified": True,
        "raw_sink": False,
        "body_discarding": True,
        "current_cookie_jar": True,
        "same_client_get": True,
        "independent_control": True,
        "stale_evidence_rejected": True,
        "nonzero_on_failure": True,
    }
    fixture.rewrite("acceptance", acceptance)
    fixture.put_request({"schema": "captured-evidence-request/v1", "artifacts": fixture.descriptors})
    return fixture


def test_builder_emits_only_nine_real_artifact_documents(tmp_path: Path) -> None:
    """Copying identities without hashing their backing files must break this test."""
    fixture = _fixture(tmp_path)
    output = tmp_path / "bundle"
    result = evidence.build_bundle(fixture.root / "request.json", output)
    assert result == {"status": "PASS", "source_sha": GIT_SHA, "artifacts_total": 9}
    assert {path.name for path in output.iterdir()} == set(canary._OFFLINE_ARTIFACTS)
    assert canary.validate_offline_evidence(output) == result
    manifest = json.loads((output / "00-final-evidence-manifest.json").read_text())
    assert manifest["source_sha256"] == _sha(b"real decoded source fixture")
    assert manifest["program_sha256"] == _sha(b"\x00\x01\x02\x03\x04\x05")
    assert manifest["program_fnv1a64"] == _fnv(b"\x00\x01\x02\x03\x04\x05")
    assert manifest["native_runner_sha256"] == _sha(b"native replay runner fixture")
    prefix = json.loads((output / "01-captured-prefix.json").read_text())
    assert len(prefix["entries"]) == len(prefix["oracle_steps"]) == 13
    assert prefix["entries"][-1]["native"]["continuation"] == "Return"
    acceptance = json.loads((output / "07-acceptance-offline.json").read_text())
    assert acceptance["cases"] == fixture.values["acceptance"]["proof"]["cases"]
    assert "inputs" not in json.dumps(manifest)


def test_missing_inputs_name_exact_artifacts_and_write_no_bundle(tmp_path: Path) -> None:
    """Defaulting absent gates to PASS must break this test."""
    fixture = _fixture(tmp_path)
    for name in ("listing", "clean_frame_evidence", "acceptance"):
        del fixture.descriptors[name]
    fixture.put_request({"schema": "captured-evidence-request/v1", "artifacts": fixture.descriptors})
    output = tmp_path / "bundle"
    result = evidence.build_bundle(fixture.root / "request.json", output)
    assert result["status"] == "BLOCKED"
    assert result["missing"] == ["acceptance", "clean_frame_evidence", "listing"]
    assert result["invalid"] == []
    assert not output.exists()


def test_descriptor_length_and_hash_mismatch_are_not_rewritten(tmp_path: Path) -> None:
    """Repairing a stale descriptor to make it pass must break this test."""
    fixture = _fixture(tmp_path)
    (fixture.root / "program.bin").write_bytes(b"changed")
    output = tmp_path / "bundle"
    result = evidence.build_bundle(fixture.root / "request.json", output)
    assert result["status"] == "BLOCKED"
    assert result["invalid"] == [{"artifact": "program", "reason": "descriptor_mismatch"}]
    assert not output.exists()


@pytest.mark.parametrize(
    ("name", "mutation"),
    [
        ("prefix", lambda document: document.update(complete=False)),
        ("prefix", lambda document: document.update(capturedSteps=12)),
        ("native_replay", lambda document: document.update(status="FAIL", passed=2)),
        ("native_replay", lambda document: document["steps"][10].update(outcome="failed")),
        ("differential", lambda document: document.update(verdict="MISMATCH")),
    ],
)
def test_j7_prefix_replay_and_differential_must_be_green(
    tmp_path: Path, name: str, mutation: object,
) -> None:
    """Promoting the current partial/failed replay to full_match must break these tests."""
    fixture = _fixture(tmp_path)
    document = fixture.values[name]
    mutation(document)
    fixture.rewrite(name, document)
    output = tmp_path / "bundle"
    result = evidence.build_bundle(fixture.root / "request.json", output)
    assert result["status"] == "BLOCKED"
    assert {item["artifact"] for item in result["invalid"]} >= {name}
    assert not output.exists()


def test_literal_13_step_linkage_and_terminal_are_required(tmp_path: Path) -> None:
    """Dropping seq12 or accepting a nonterminal seq12 must break this test."""
    fixture = _fixture(tmp_path)
    prefix = fixture.values["prefix"]
    prefix["steps"] = prefix["steps"][:-1]
    prefix["capturedSteps"] = 12
    fixture.rewrite("prefix", prefix)
    assert not (tmp_path / "bundle").exists()
    assert evidence.build_bundle(fixture.root / "request.json", tmp_path / "bundle")["status"] == "BLOCKED"

    fixture = _fixture(tmp_path / "second")
    prefix = fixture.values["prefix"]
    prefix["steps"][-1]["next"]["pc"] = 129
    fixture.rewrite("prefix", prefix)
    result = evidence.build_bundle(fixture.root / "request.json", tmp_path / "second-bundle")
    assert result["status"] == "BLOCKED"
    assert not (tmp_path / "second-bundle").exists()


@pytest.mark.parametrize("field", (
    "failures_total", "past_end", "undecoded", "no_handler", "faults",
    "too_many_paths", "depth_limited", "unfollowed", "throwing",
    "static_find_calls", "static_machine_calls", "static_entry_retries",
))
def test_listing_failure_and_static_fallback_counters_stay_zero(
    tmp_path: Path, field: str,
) -> None:
    """Ignoring one Listing failure class must break its parameterized test."""
    fixture = _fixture(tmp_path)
    document = fixture.values["listing"]
    document["proof"][field] = 1
    fixture.rewrite("listing", document)
    result = evidence.build_bundle(fixture.root / "request.json", tmp_path / "bundle")
    assert result["status"] == "BLOCKED"
    assert not (tmp_path / "bundle").exists()


def test_installation_requires_initial_call_and_real_probe_contract(tmp_path: Path) -> None:
    """Factory-shaped output without CapturedInitializeKey proof must fail closed."""
    fixture = _fixture(tmp_path)
    document = fixture.values["installation"]
    del document["initial_call"]
    fixture.rewrite("installation", document)
    result = evidence.build_bundle(fixture.root / "request.json", tmp_path / "bundle")
    assert result["status"] == "BLOCKED"
    assert not (tmp_path / "bundle").exists()

    fixture = _fixture(tmp_path / "second")
    document = fixture.values["installation"]
    document["proof"]["probe_contract"].pop()
    fixture.rewrite("installation", document)
    assert evidence.build_bundle(
        fixture.root / "request.json", tmp_path / "second-bundle",
    )["status"] == "BLOCKED"


def test_payload_requires_evaluated_oracle_and_every_codec_vector(tmp_path: Path) -> None:
    """Shape-only field parity or a skipped independent codec vector must fail."""
    fixture = _fixture(tmp_path)
    document = fixture.values["payload_codec"]
    document["oracle"]["evaluated_values"] = False
    document["proof"]["codec_vectors"] = document["proof"]["codec_vectors"][:-1]
    fixture.rewrite("payload_codec", document)
    result = evidence.build_bundle(fixture.root / "request.json", tmp_path / "bundle")
    assert result["status"] == "BLOCKED"
    assert not (tmp_path / "bundle").exists()


def test_safari_frame_and_final_wheel_must_match_exact_bytes(tmp_path: Path) -> None:
    """Substituting a truthful frame from another profile must break this test."""
    fixture = _fixture(tmp_path)
    other_frame = {"properties": {"other": "object", "d.cookie": {"string": ""}}}
    fixture.descriptors["clean_frame"] = fixture.put("clean-frame.json", _json_bytes(other_frame))
    fixture.put_request({"schema": "captured-evidence-request/v1", "artifacts": fixture.descriptors})
    result = evidence.build_bundle(fixture.root / "request.json", tmp_path / "bundle")
    assert result["status"] == "BLOCKED"
    assert not (tmp_path / "bundle").exists()


def test_synthetic_loopback_mechanics_cannot_replace_real_g3_payload(tmp_path: Path) -> None:
    """The existing example-local synthetic encoder must not satisfy G5."""
    fixture = _fixture(tmp_path)
    document = fixture.values["loopback"]
    document["transport"]["payload_source"] = "synthetic-example"
    fixture.rewrite("loopback", document)
    result = evidence.build_bundle(fixture.root / "request.json", tmp_path / "bundle")
    assert result["status"] == "BLOCKED"
    assert not (tmp_path / "bundle").exists()


def test_g6_cases_must_come_complete_from_the_real_run_artifact(tmp_path: Path) -> None:
    """Filling a missing G6 case from static expectations must break this test."""
    fixture = _fixture(tmp_path)
    document = fixture.values["acceptance"]
    document["proof"]["cases"] = [
        case for case in document["proof"]["cases"] if case["name"] != "control_transport_proxy"
    ]
    fixture.rewrite("acceptance", document)
    result = evidence.build_bundle(fixture.root / "request.json", tmp_path / "bundle")
    assert result["status"] == "BLOCKED"
    assert not (tmp_path / "bundle").exists()


def test_failed_build_never_replaces_an_existing_bundle(tmp_path: Path) -> None:
    """Atomic all-or-nothing publication must preserve a prior valid bundle."""
    fixture = _fixture(tmp_path)
    output = tmp_path / "bundle"
    assert evidence.build_bundle(fixture.root / "request.json", output)["status"] == "PASS"
    before = {path.name: path.read_bytes() for path in output.iterdir()}
    fixture.descriptors["acceptance"]["sha256"] = "0" * 64
    fixture.put_request({"schema": "captured-evidence-request/v1", "artifacts": fixture.descriptors})
    result = evidence.build_bundle(fixture.root / "request.json", output)
    assert result["status"] == "BLOCKED"
    assert before == {path.name: path.read_bytes() for path in output.iterdir()}


def test_validator_rechecks_source_and_runtime_identity(tmp_path: Path) -> None:
    """A validator that only checks JSON shape must reject the wrong source/runtime."""
    fixture = _fixture(tmp_path)
    output = tmp_path / "bundle"
    evidence.build_bundle(fixture.root / "request.json", output)
    assert evidence.validate_bundle(output, expected_source_sha="b" * 40)["stage"] == "source_identity"
    runtime = {
        "head_sha": GIT_SHA,
        "clean_tree": True,
        "native_build_sha256": _sha(b"native build fixture"),
        "native_runner_sha256": _sha(b"native replay runner fixture"),
        "native_wheel_sha256": json.loads((output / "00-final-evidence-manifest.json").read_text())["wheel_sha256"],
        "profile_sha256": json.loads((output / "00-final-evidence-manifest.json").read_text())["profile_sha256"],
    }
    assert evidence.validate_bundle(output, runtime=runtime)["status"] == "PASS"


def test_malformed_replay_steps_fail_closed_instead_of_raising(tmp_path: Path) -> None:
    """A null step list must be rejected before len(), zip(), or iteration."""
    fixture = _fixture(tmp_path)
    document = fixture.values["native_replay"]
    document["steps"] = None
    fixture.rewrite("native_replay", document)
    result = evidence.build_bundle(fixture.root / "request.json", tmp_path / "bundle")
    assert result["status"] == "BLOCKED"
    assert result["invalid"] == [{"artifact": "native_replay", "reason": "replay_invalid"}]
    assert not (tmp_path / "bundle").exists()


def test_wheel_members_are_checked_from_the_hashed_byte_snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Reopening a replaced wheel by path must not change the evidence identity."""
    fixture = _fixture(tmp_path)
    wheel_path = fixture.root / "native.whl"
    expected_sha256 = _sha(wheel_path.read_bytes())
    real_zipfile = zipfile.ZipFile

    def replace_before_open(file: object, *args: object, **kwargs: object) -> zipfile.ZipFile:
        wheel_path.write_bytes(b"concurrent replacement")
        return real_zipfile(file, *args, **kwargs)

    monkeypatch.setattr(evidence.zipfile, "ZipFile", replace_before_open)
    output = tmp_path / "bundle"
    result = evidence.build_bundle(fixture.root / "request.json", output)
    assert result["status"] == "PASS"
    manifest = json.loads((output / "00-final-evidence-manifest.json").read_text())
    assert manifest["wheel_sha256"] == expected_sha256


def _rebind_replay_identities(fixture: Fixture) -> None:
    differential = fixture.values["differential"]
    differential["oracle_sha256"] = fixture.descriptors["prefix"]["sha256"]
    differential["native_replay_sha256"] = fixture.descriptors["native_replay"]["sha256"]
    fixture.rewrite("differential", differential)
    for name in (
        "listing", "installation", "payload_codec", "profile_preflight", "loopback", "acceptance",
    ):
        document = fixture.values[name]
        document["native_replay_sha256"] = fixture.descriptors["native_replay"]["sha256"]
        fixture.rewrite(name, document)


def test_oracle_rejects_consistently_rehashed_wrong_literal_opcode(tmp_path: Path) -> None:
    """A linked 13-step chain is not the captured V2 oracle if seq10 changes opcode."""
    fixture = _fixture(tmp_path)
    prefix = fixture.values["prefix"]
    prefix["steps"][10]["opcode"] = 152
    fixture.rewrite("prefix", prefix)
    replay = fixture.values["native_replay"]
    replay["steps"][10]["actualOpcode"] = 152
    replay["steps"][10]["nativeReport"]["opcode"] = 152
    fixture.rewrite("native_replay", replay)
    _rebind_replay_identities(fixture)
    output = tmp_path / "bundle"
    result = evidence.build_bundle(fixture.root / "request.json", output)
    assert result["status"] == "BLOCKED"
    assert result["invalid"] == [{"artifact": "prefix", "reason": "oracle_identity"}]
    assert not output.exists()


def test_expected_source_sha_is_enforced_by_build_and_audit(tmp_path: Path) -> None:
    """The expected reviewed SHA must reach the final validator in both modes."""
    fixture = _fixture(tmp_path)
    output = tmp_path / "bundle"
    result = evidence.build_bundle(
        fixture.root / "request.json", output, expected_source_sha="b" * 40,
    )
    assert result["status"] == "BLOCKED"
    assert result["invalid"] == [{"artifact": "source_identity", "reason": "cross_gate_failed"}]
    assert not output.exists()
    audit = evidence.audit_request(
        fixture.root / "request.json", expected_source_sha="b" * 40,
    )
    assert audit == {"status": "FAILED", "stage": "source_identity"}


def test_cli_expected_source_sha_covers_build_and_audit(
    tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    """The CLI option must not be silently limited to --validate."""
    fixture = _fixture(tmp_path)
    output = tmp_path / "bundle"
    build_rc = evidence.main([
        "--request", str(fixture.root / "request.json"),
        "--output", str(output),
        "--expected-source-sha", "b" * 40,
    ])
    assert build_rc == 2
    assert json.loads(capsys.readouterr().out) == {
        "status": "BLOCKED", "missing": [],
        "invalid": [{"artifact": "source_identity", "reason": "cross_gate_failed"}],
    }
    assert not output.exists()
    audit_rc = evidence.main([
        "--request", str(fixture.root / "request.json"),
        "--audit-only", "--expected-source-sha", "b" * 40,
    ])
    assert audit_rc == 2
    assert json.loads(capsys.readouterr().out) == {"status": "FAILED", "stage": "source_identity"}


@pytest.mark.parametrize(
    ("probe_name", "claimed_independent"),
    [("zero", True), ("independent_zero", False), ("independent_alternate", False)],
)
def test_probe_independence_must_match_the_actual_probe_role(
    tmp_path: Path, probe_name: str, claimed_independent: bool,
) -> None:
    """Names alone cannot prove independent factory instances or same-instance controls."""
    fixture = _fixture(tmp_path)
    document = fixture.values["installation"]
    probe = next(
        probe for probe in document["proof"]["probe_contract"] if probe["name"] == probe_name
    )
    probe["independent_instance"] = claimed_independent
    fixture.rewrite("installation", document)
    output = tmp_path / "bundle"
    result = evidence.build_bundle(fixture.root / "request.json", output)
    assert result["status"] == "BLOCKED"
    assert result["invalid"] == [{"artifact": "installation", "reason": "probe_independence"}]
    assert not output.exists()


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("engine", "playwright-webkit"),
        ("engine", "edge"),
        ("browser_version", "27.2"),
        ("browser_version", "26.2"),
        ("production_identity_claim", False),
        ("cookie_policy", "d.cookie was not read; its serialized value is empty"),
    ],
)
def test_safari_producer_contract_rejects_wrong_identity_fields(
    tmp_path: Path, field: str, value: object,
) -> None:
    """Only the approved native Safari 26.6.3 producer contract may pass."""
    fixture = _fixture(tmp_path)
    document = fixture.values["clean_frame_evidence"]
    document[field] = value
    fixture.rewrite("clean_frame_evidence", document)
    output = tmp_path / "bundle"
    result = evidence.build_bundle(fixture.root / "request.json", output)
    assert result["status"] == "BLOCKED"
    assert result["invalid"] == [{"artifact": "clean_frame_evidence", "reason": "capture_invalid"}]
    assert not output.exists()


@pytest.mark.parametrize(("field", "value"), [("duplicateCount", 1), ("navigatorAlias", False)])
def test_safari_iframe_provenance_rejects_contradictory_collection_facts(
    tmp_path: Path, field: str, value: object,
) -> None:
    """Duplicate paths or a missing navigator alias invalidate the captured frame."""
    fixture = _fixture(tmp_path)
    document = fixture.values["clean_frame_evidence"]
    document["iframe"][field] = value
    fixture.rewrite("clean_frame_evidence", document)
    output = tmp_path / "bundle"
    result = evidence.build_bundle(fixture.root / "request.json", output)
    assert result["status"] == "BLOCKED"
    assert result["invalid"] == [{"artifact": "clean_frame_evidence", "reason": "capture_invalid"}]
    assert not output.exists()


def test_safari_profile_and_inline_frame_must_use_the_tracked_user_agent(
    tmp_path: Path,
) -> None:
    """A desktop/Edge UA cannot be transplanted into the default Safari profile."""
    fixture = _fixture(tmp_path, safari_ua="desktop-edge-contract-violation")
    output = tmp_path / "bundle"
    result = evidence.build_bundle(fixture.root / "request.json", output)
    assert result["status"] == "BLOCKED"
    assert result["invalid"] == [{"artifact": "profile_preflight", "reason": "safari_identity"}]
    assert not output.exists()


@pytest.mark.parametrize("name", (
    "payload_oracle", "wire_oracle", "raw_request", "raw_response",
    "stage2_program", "stage2", "native_verification",
))
def test_independent_provenance_and_stage2_inputs_are_mandatory(
    tmp_path: Path, name: str,
) -> None:
    """Omitting an oracle or native verification artifact must block before publication."""
    fixture = _fixture(tmp_path)
    del fixture.descriptors[name]
    fixture.put_request({"schema": "captured-evidence-request/v1", "artifacts": fixture.descriptors})
    output = tmp_path / "bundle"
    result = evidence.build_bundle(fixture.root / "request.json", output)
    assert result["status"] == "BLOCKED"
    assert result["missing"] == [name]
    assert not output.exists()


def test_payload_boolean_claims_cannot_replace_the_independent_plaintext(
    tmp_path: Path,
) -> None:
    """Changing private oracle bytes without changing claim booleans must fail."""
    fixture = _fixture(tmp_path)
    oracle = fixture.values["payload_oracle"]
    oracle["plaintext"] = fixture.put(
        "reference-plaintext.json", b"same-implementation-roundtrip-is-not-an-oracle",
    )
    fixture.rewrite("payload_oracle", oracle)
    output = tmp_path / "bundle"
    result = evidence.build_bundle(fixture.root / "request.json", output)
    assert result["status"] == "BLOCKED"
    assert {"artifact": "payload_codec", "reason": "plaintext_mismatch"} in result["invalid"]
    assert not output.exists()


@pytest.mark.parametrize("name", ("raw_request", "raw_response"))
def test_loopback_requires_the_exact_independent_wire_bytes(
    tmp_path: Path, name: str,
) -> None:
    """A producer's matching digest claims cannot authenticate substituted wire bytes."""
    fixture = _fixture(tmp_path)
    fixture.descriptors[name] = fixture.put(f"{name}.bin", b"substituted private wire bytes")
    fixture.put_request({"schema": "captured-evidence-request/v1", "artifacts": fixture.descriptors})
    output = tmp_path / "bundle"
    result = evidence.build_bundle(fixture.root / "request.json", output)
    assert result["status"] == "BLOCKED"
    assert {"artifact": "wire_oracle", "reason": "wire_identity"} in result["invalid"]
    assert not output.exists()


def test_stage2_listing_must_match_the_independent_response_program(
    tmp_path: Path,
) -> None:
    """A stage2 declaration for another program must not pass the mandatory gate."""
    fixture = _fixture(tmp_path)
    fixture.descriptors["stage2_program"] = fixture.put("stage2-program.bin", b"other response program")
    stage2 = fixture.values["stage2"]
    stage2["response_program_sha256"] = fixture.descriptors["stage2_program"]["sha256"]
    stage2["response_program_fnv1a64"] = _fnv(b"other response program")
    fixture.rewrite("stage2", stage2)
    loopback = fixture.values["loopback"]
    loopback["proof"]["response_program_sha256"] = fixture.descriptors["stage2_program"]["sha256"]
    loopback["proof"]["expected_response_program_sha256"] = fixture.descriptors["stage2_program"]["sha256"]
    fixture.rewrite("loopback", loopback)
    fixture.put_request({"schema": "captured-evidence-request/v1", "artifacts": fixture.descriptors})
    output = tmp_path / "bundle"
    result = evidence.build_bundle(fixture.root / "request.json", output)
    assert result["status"] == "BLOCKED"
    assert {"artifact": "stage2", "reason": "response_program_mismatch"} in result["invalid"]
    assert not output.exists()


def test_safari_self_declaration_cannot_replace_native_verification(
    tmp_path: Path,
) -> None:
    """Native verification must bind the exact frame, not only production_identity_claim."""
    fixture = _fixture(tmp_path)
    verification = fixture.values["native_verification"]
    verification["clean_frame_sha256"] = "0" * 64
    fixture.rewrite("native_verification", verification)
    output = tmp_path / "bundle"
    result = evidence.build_bundle(fixture.root / "request.json", output)
    assert result["status"] == "BLOCKED"
    assert {"artifact": "native_verification", "reason": "native_identity"} in result["invalid"]
    assert not output.exists()


def test_stage2_listing_failures_cannot_be_promoted_to_pass(tmp_path: Path) -> None:
    """A present but failed source-matched stage2 Listing is still a hard stop."""
    fixture = _fixture(tmp_path)
    stage2 = fixture.values["stage2"]
    stage2["listing"]["undecoded"] = 1
    fixture.rewrite("stage2", stage2)
    output = tmp_path / "bundle"
    result = evidence.build_bundle(fixture.root / "request.json", output)
    assert result["status"] == "BLOCKED"
    assert {"artifact": "stage2", "reason": "source_matched_listing_required"} in result["invalid"]
    assert not output.exists()


def _rebind_payload_oracle(fixture: Fixture) -> None:
    payload = fixture.values["payload_codec"]
    payload["oracle"]["artifact_sha256"] = fixture.descriptors["payload_oracle"]["sha256"]
    fixture.rewrite("payload_codec", payload)


def _rebind_wire_oracle(fixture: Fixture) -> None:
    wire = fixture.values["wire_oracle"]
    wire["request"] = fixture.descriptors["raw_request"]
    wire["response"] = fixture.descriptors["raw_response"]
    fixture.rewrite("wire_oracle", wire)
    production = json.loads((fixture.root / "production-wire.json").read_text())
    production["request"] = fixture.descriptors["raw_request"]
    production["response"] = fixture.descriptors["raw_response"]
    fixture.descriptors["production_wire"] = fixture.put("production-wire.json", _json_bytes(production))
    loopback = fixture.values["loopback"]
    loopback["transport"]["wire_oracle_sha256"] = fixture.descriptors["wire_oracle"]["sha256"]
    loopback["transport"]["production_wire_sha256"] = fixture.descriptors["production_wire"]["sha256"]
    loopback["transport"]["raw_request_sha256"] = fixture.descriptors["raw_request"]["sha256"]
    loopback["transport"]["raw_response_sha256"] = fixture.descriptors["raw_response"]["sha256"]
    fixture.rewrite("loopback", loopback)


def test_coherently_rebound_same_implementation_payload_is_rejected(tmp_path: Path) -> None:
    """Rehashing a same-implementation reference must not restore provenance."""
    fixture = _fixture(tmp_path)
    oracle = fixture.values["payload_oracle"]
    oracle["producer"] = "production-payload-builder"
    oracle["implementation"] = "payload::build"
    oracle["plaintext"] = fixture.put("reference-plaintext.json", b'{"sameImplementation":true}')
    fixture.rewrite("payload_oracle", oracle)
    fixture.descriptors["production_plaintext"] = fixture.put(
        "production-plaintext.json", b'{"sameImplementation":true}',
    )
    _rebind_payload_oracle(fixture)
    output = tmp_path / "bundle"
    result = evidence.build_bundle(fixture.root / "request.json", output)
    assert result["status"] == "BLOCKED"
    assert {"artifact": "payload_oracle", "reason": "provenance_invalid"} in result["invalid"]
    assert not output.exists()


def test_coherently_rebound_synthetic_wire_is_rejected(tmp_path: Path) -> None:
    """Synthetic response labels remain invalid even after every descriptor is rehashed."""
    fixture = _fixture(tmp_path)
    wire = fixture.values["wire_oracle"]
    wire["producer"] = "synthetic-loopback"
    fixture.rewrite("wire_oracle", wire)
    _rebind_wire_oracle(fixture)
    output = tmp_path / "bundle"
    result = evidence.build_bundle(fixture.root / "request.json", output)
    assert result["status"] == "BLOCKED"
    assert {"artifact": "wire_oracle", "reason": "provenance_invalid"} in result["invalid"]
    assert not output.exists()


def test_synthetic_response_claim_is_rejected(tmp_path: Path) -> None:
    """The legacy synthetic response label cannot pass the real-response gate."""
    fixture = _fixture(tmp_path)
    loopback = fixture.values["loopback"]
    loopback["transport"]["response"] = "synthetic-2xx-masked-base64"
    fixture.rewrite("loopback", loopback)
    output = tmp_path / "bundle"
    result = evidence.build_bundle(fixture.root / "request.json", output)
    assert result["status"] == "BLOCKED"
    assert result["invalid"] == [{
        "artifact": "loopback", "reason": "transport_provenance_invalid",
    }]
    assert not output.exists()


def test_coherently_rebound_unrelated_response_and_program_are_rejected(tmp_path: Path) -> None:
    """The builder must derive the response program instead of trusting a new declaration."""
    fixture = _fixture(tmp_path)
    program = b"unrelated response program"
    inner = base64.b64encode(program)
    ray = fixture.values["wire_oracle"]["ray"]
    mask = 32
    for byte in (ray + "_0").encode("ascii"):
        mask ^= byte
    response = base64.b64encode(bytes(
        (byte + mask + index % 65535) % 255 for index, byte in enumerate(inner)
    ))
    fixture.descriptors["raw_response"] = fixture.put("raw-response.bin", response)
    fixture.descriptors["stage2_program"] = fixture.put("stage2-program.bin", b"declared other program")
    _rebind_wire_oracle(fixture)
    stage2 = fixture.values["stage2"]
    stage2["response_program_sha256"] = fixture.descriptors["stage2_program"]["sha256"]
    stage2["response_program_fnv1a64"] = _fnv(b"declared other program")
    fixture.rewrite("stage2", stage2)
    output = tmp_path / "bundle"
    result = evidence.build_bundle(fixture.root / "request.json", output)
    assert result["status"] == "BLOCKED"
    assert {"artifact": "stage2", "reason": "response_program_mismatch"} in result["invalid"]
    assert not output.exists()


def test_coherently_rebound_non_native_safari_is_rejected(tmp_path: Path) -> None:
    """A non-native execution record cannot be repaired by matching its declared hashes."""
    fixture = _fixture(tmp_path)
    execution = json.loads((fixture.root / "native-execution.json").read_text())
    execution["runner"] = "playwright-webkit"
    execution["native_api"] = "page.evaluate"
    fixture.descriptors["native_execution"] = fixture.put(
        "native-execution.json", _json_bytes(execution),
    )
    fixture.put_request({"schema": "captured-evidence-request/v1", "artifacts": fixture.descriptors})
    output = tmp_path / "bundle"
    result = evidence.build_bundle(fixture.root / "request.json", output)
    assert result["status"] == "BLOCKED"
    assert {"artifact": "native_execution", "reason": "execution_invalid"} in result["invalid"]
    assert not output.exists()


def test_malformed_raw_response_is_blocked_without_exception(tmp_path: Path) -> None:
    """Invalid outer base64 must produce a sanitized BLOCKED result, not a traceback."""
    fixture = _fixture(tmp_path)
    fixture.descriptors["raw_response"] = fixture.put("raw-response.bin", b"not base64!")
    _rebind_wire_oracle(fixture)
    fixture.put_request({"schema": "captured-evidence-request/v1", "artifacts": fixture.descriptors})
    output = tmp_path / "bundle"
    result = evidence.build_bundle(fixture.root / "request.json", output)
    assert result["status"] == "BLOCKED"
    assert {"artifact": "wire_oracle", "reason": "response_decode_invalid"} in result["invalid"]
    assert not output.exists()


def test_invalid_native_verifier_does_not_reach_unbound_hash_checks(tmp_path: Path) -> None:
    """A bad producer must return BLOCKED before native execution hash validation."""
    fixture = _fixture(tmp_path)
    verification = fixture.values["native_verification"]
    verification["producer"] = "unverified-producer"
    fixture.rewrite("native_verification", verification)
    output = tmp_path / "bundle"
    result = evidence.build_bundle(fixture.root / "request.json", output)
    assert result["status"] == "BLOCKED"
    assert result["invalid"] == [{
        "artifact": "native_verification", "reason": "verification_invalid",
    }]
    assert not output.exists()


def test_missing_reference_plaintext_is_blocked_without_exception(tmp_path: Path) -> None:
    """A missing independent plaintext file must not reach uninitialized identity checks."""
    fixture = _fixture(tmp_path)
    (fixture.root / "reference-plaintext.json").unlink()
    output = tmp_path / "bundle"
    result = evidence.build_bundle(fixture.root / "request.json", output)
    assert result["status"] == "BLOCKED"
    assert result["missing"] == ["payload_oracle.plaintext"]
    assert result["invalid"] == []
    assert not output.exists()


def test_reference_plaintext_hash_mismatch_is_blocked_without_exception(tmp_path: Path) -> None:
    """A stale independent plaintext descriptor must fail before identity comparison."""
    fixture = _fixture(tmp_path)
    (fixture.root / "reference-plaintext.json").write_bytes(b"changed after descriptor")
    output = tmp_path / "bundle"
    result = evidence.build_bundle(fixture.root / "request.json", output)
    assert result["status"] == "BLOCKED"
    assert result["missing"] == []
    assert result["invalid"] == [{
        "artifact": "payload_oracle.plaintext", "reason": "descriptor_mismatch",
    }]
    assert not output.exists()


def test_listing_total_includes_auxiliary_closures_beyond_13_prefix_steps(
    tmp_path: Path,
) -> None:
    """Thirteen prefix steps must not be misused as the total Listing instruction count."""
    fixture = _fixture(tmp_path)
    output = tmp_path / "bundle"
    assert evidence.build_bundle(fixture.root / "request.json", output)["status"] == "PASS"
    listing = json.loads((output / "02-captured-listing.json").read_text())
    assert listing["instructions_total"] == 14
    assert listing["initialization_instructions"] == 13

    fixture = _fixture(tmp_path / "second")
    listing = fixture.values["listing"]
    listing["proof"]["instructions_total"] = 13
    fixture.rewrite("listing", listing)
    result = evidence.build_bundle(fixture.root / "request.json", tmp_path / "second-bundle")
    assert result["status"] == "BLOCKED"
    assert result["invalid"] == [{"artifact": "listing", "reason": "instruction_count"}]
    assert not (tmp_path / "second-bundle").exists()
