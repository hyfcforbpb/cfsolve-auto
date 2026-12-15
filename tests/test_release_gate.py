"""Offline contracts for the atomic candidate/stable release gate."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from cfsolve_auto.maintenance.release_gate import (
    ReleaseGate,
    ReleaseGateError,
    StateIntegrityError,
    ValidationError,
    main,
)


def evidence(**overrides: object) -> dict[str, object]:
    result: dict[str, object] = {
        "capture": "PASS",
        "native_acceptance": "PASS",
        "negative_control": "PASS",
        "protocol_matrix": {"turnstile": "PASS", "challenge_page": "PASS", "jsd": "PASS", "interstitial": "PASS"},
    }
    result.update(overrides)
    return result


def read_json(path: Path) -> dict[str, object]:
    return json.loads(path.read_text(encoding="utf-8"))


def test_promote_requires_every_gate_and_preserves_previous_stable(tmp_path: Path) -> None:
    gate = ReleaseGate(tmp_path / "state.json")
    gate.submit_candidate("candidate-1", evidence())
    assert gate.promote() is True
    assert gate.snapshot()["stable"] == "candidate-1"
    assert gate.snapshot()["previous_stable"] is None

    gate.submit_candidate("candidate-2", evidence())
    assert gate.promote() is True
    assert gate.snapshot()["stable"] == "candidate-2"
    assert gate.snapshot()["previous_stable"] == "candidate-1"
    assert gate.snapshot()["candidate"] is None


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("capture", "FAIL"),
        ("capture", "INCONCLUSIVE"),
        ("native_acceptance", "FAIL"),
        ("native_acceptance", "INCONCLUSIVE"),
        ("negative_control", "FAIL"),
        ("negative_control", "INCONCLUSIVE"),
        ("protocol_matrix", {"turnstile": "PASS", "challenge_page": "PASS", "jsd": "PASS", "interstitial": "FAIL"}),
        ("protocol_matrix", {"turnstile": "PASS", "challenge_page": "PASS", "jsd": "PASS", "interstitial": "INCONCLUSIVE"}),
    ],
)
def test_failed_or_inconclusive_evidence_never_changes_stable(
    tmp_path: Path, field: str, value: object
) -> None:
    gate = ReleaseGate(tmp_path / "state.json")
    gate.submit_candidate("known-good", evidence())
    gate.promote()
    before = (tmp_path / "state.json").read_bytes()

    gate.submit_candidate("unsafe", evidence(**{field: value}))

    assert gate.promote() is False
    assert gate.snapshot()["stable"] == "known-good"
    assert gate.snapshot()["previous_stable"] is None
    assert gate.snapshot()["candidate"] is None
    assert gate.snapshot()["rejected"] == "unsafe"
    assert (tmp_path / "state.json").read_bytes() != before
    stable = gate.snapshot()["stable"]
    assert ReleaseGate(tmp_path / "state.json").snapshot()["stable"] == stable


def test_missing_or_empty_protocol_matrix_is_rejected_without_writing(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    gate = ReleaseGate(path)
    for matrix in (None, {}, {"turnstile": "PASS"}, []):
        with pytest.raises(ValidationError):
            gate.submit_candidate("unsafe", evidence(protocol_matrix=matrix))
    assert not path.exists()


def test_rollback_restores_previous_and_is_idempotent(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    gate = ReleaseGate(path)
    assert gate.rollback() is False
    assert not path.exists()

    for candidate in ("one", "two"):
        gate.submit_candidate(candidate, evidence())
        gate.promote()
    assert gate.rollback() is True
    restored = gate.snapshot()
    assert restored["stable"] == "one"
    assert restored["previous_stable"] is None
    assert restored["candidate"] is None
    before = path.read_bytes()

    assert gate.rollback() is False
    assert gate.snapshot() == restored
    assert path.read_bytes() == before


def test_repeated_promote_and_rejected_candidate_are_safe_noops(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    gate = ReleaseGate(path)
    gate.submit_candidate("one", evidence())
    assert gate.promote() is True
    before = path.read_bytes()
    assert gate.promote() is False
    assert path.read_bytes() == before

    gate.submit_candidate("bad", evidence(capture="FAIL"))
    assert gate.promote() is False
    rejected = path.read_bytes()
    assert gate.promote() is False
    assert path.read_bytes() == rejected


def test_state_is_canonical_hashed_json_and_survives_reload(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    gate = ReleaseGate(path)
    gate.submit_candidate("candidate-1", evidence())
    gate.promote()
    document = read_json(path)
    state_hash = document.pop("state_hash")
    canonical = json.dumps(
        document, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")

    assert state_hash == hashlib.sha256(canonical).hexdigest()
    assert ReleaseGate(path).snapshot() == gate.snapshot()
    assert path.read_bytes().endswith(b"\n")


def test_pending_candidate_verdict_survives_reload(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    ReleaseGate(path).submit_candidate("candidate", evidence())

    restored = ReleaseGate(path)
    assert restored.promote() is True
    assert restored.snapshot()["stable"] == "candidate"


def test_repeated_identical_submission_does_not_rewrite_or_change_verdict(
    tmp_path: Path,
) -> None:
    path = tmp_path / "state.json"
    gate = ReleaseGate(path)
    gate.submit_candidate("candidate", evidence())
    before = path.read_bytes()

    assert gate.submit_candidate("candidate", evidence()) is False
    assert path.read_bytes() == before
    assert gate.promote() is True
    assert gate.snapshot()["stable"] == "candidate"


def test_resubmitting_same_id_with_new_verdict_replaces_pending_candidate(
    tmp_path: Path,
) -> None:
    gate = ReleaseGate(tmp_path / "state.json")
    gate.submit_candidate("candidate", evidence(capture="FAIL"))
    gate.submit_candidate("candidate", evidence())

    assert gate.promote() is True
    assert gate.snapshot()["stable"] == "candidate"


def test_tampered_or_malformed_state_is_not_trusted(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    gate = ReleaseGate(path)
    gate.submit_candidate("one", evidence())
    gate.promote()
    document = read_json(path)
    document["stable"] = "tampered"
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(StateIntegrityError):
        ReleaseGate(path)

    path.write_text("[]", encoding="utf-8")
    with pytest.raises(StateIntegrityError):
        ReleaseGate(path)
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(StateIntegrityError):
        ReleaseGate(path)


def test_failed_atomic_replace_keeps_old_state_and_memory_consistent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "state.json"
    gate = ReleaseGate(path)
    gate.submit_candidate("one", evidence())
    gate.promote()
    before = path.read_bytes()
    gate.submit_candidate("two", evidence())
    before = path.read_bytes()

    def fail_replace(source: object, destination: object) -> None:
        raise OSError("simulated replace failure")

    monkeypatch.setattr("cfsolve_auto.maintenance.release_gate.os.replace", fail_replace)
    with pytest.raises(ReleaseGateError):
        gate.promote()

    assert path.read_bytes() == before
    assert gate.snapshot()["stable"] == "one"
    assert gate.snapshot()["candidate"] == "two"
    assert list(tmp_path.iterdir()) == [path]


@pytest.mark.parametrize(
    "candidate",
    ["", "  ", "../escape", "nested/name", "nested\\name", ".", "a\x00b", 7],
)
def test_candidate_ids_cannot_be_paths_or_invalid_values(
    tmp_path: Path, candidate: object
) -> None:
    gate = ReleaseGate(tmp_path / "state.json")
    with pytest.raises(ValidationError):
        gate.submit_candidate(candidate, evidence())  # type: ignore[arg-type]
    assert not (tmp_path / "state.json").exists()


@pytest.mark.parametrize(
    "field",
    ["capture", "native_acceptance", "negative_control", "protocol_matrix"],
)
def test_missing_required_evidence_is_invalid(tmp_path: Path, field: str) -> None:
    value = evidence()
    del value[field]
    with pytest.raises(ValidationError):
        ReleaseGate(tmp_path / "state.json").submit_candidate("candidate", value)


@pytest.mark.parametrize(
    "bad_evidence",
    [
        {"capture": "PASS", "token": "do-not-persist"},
        {"capture": {"status": "PASS"}},
        {"capture": True},
        {"protocol_matrix": {"http1": "PASS", "cookie": "PASS"}},
        {"protocol_matrix": {"../http1": "PASS", "http2": "PASS"}},
        {"protocol_matrix": {"http1": "pass", "http2": "PASS"}},
    ],
)
def test_evidence_is_strictly_allowlisted_and_never_persists_secrets(
    tmp_path: Path, bad_evidence: dict[str, object]
) -> None:
    path = tmp_path / "state.json"
    value = evidence()
    value.update(bad_evidence)
    with pytest.raises(ValidationError):
        ReleaseGate(path).submit_candidate("candidate", value)
    assert not path.exists()


def test_state_file_rejects_secret_fields_and_path_traversal_ids(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    gate = ReleaseGate(path)
    gate.submit_candidate("one", evidence())
    gate.promote()
    for key, value in (("stable", "../outside"), ("token", "secret")):
        document = read_json(path)
        document[key] = value
        unsigned = {k: v for k, v in document.items() if k != "state_hash"}
        document["state_hash"] = hashlib.sha256(
            json.dumps(
                unsigned, ensure_ascii=False, sort_keys=True, separators=(",", ":")
            ).encode("utf-8")
        ).hexdigest()
        path.write_text(json.dumps(document), encoding="utf-8")
        with pytest.raises(StateIntegrityError):
            ReleaseGate(path)


def test_required_protocols_may_be_a_nonempty_supported_subset(tmp_path: Path) -> None:
    gate = ReleaseGate(tmp_path / "state.json")
    gate.submit_candidate(
        "candidate",
        evidence(protocol_matrix={"turnstile": "PASS", "jsd": "PASS"}),
        required_protocols=frozenset(("turnstile", "jsd")),
    )

    assert gate.promote() is True
    with pytest.raises(ValidationError):
        gate.submit_candidate("empty", evidence(), required_protocols=frozenset())
    with pytest.raises(ValidationError):
        gate.submit_candidate(
            "missing",
            evidence(protocol_matrix={"turnstile": "PASS"}),
            required_protocols=frozenset(("turnstile", "jsd")),
        )


def candidate_directory(path: Path, *, capture_result: object = "PASS") -> Path:
    path.mkdir()
    (path / "capture-manifest.json").write_text(
        json.dumps(
            {
                "version": "0.2.0",
                "capture_id": "12345678-1234-5678-1234-567812345678",
                "target": {"id": "authorized-target", "challenge_type": "turnstile"},
                "capture": {"success": capture_result == "PASS", "oracle_result": capture_result},
            }
        ),
        encoding="utf-8",
    )
    (path / "profile.json").write_text('{"fingerprint": {"user_agent": "test"}}', encoding="utf-8")
    (path / "answers.json").write_text('{"challenge": ["test-answer"]}', encoding="utf-8")
    return path


def native_evidence(path: Path, **overrides: object) -> Path:
    candidate = path.parent / "candidate"
    digest = lambda name: hashlib.sha256((candidate / name).read_bytes()).hexdigest() if (candidate / name).exists() else "0" * 64
    value: dict[str, object] = {
        "target_id": "authorized-target",
        "capture_id": "12345678-1234-5678-1234-567812345678",
        "profile_sha256": digest("profile.json"),
        "answers_sha256": digest("answers.json"),
        "manifest_sha256": digest("capture-manifest.json"),
        "native_acceptance": "PASS",
        "negative_control": "PASS",
        "protocol_matrix": {
            "turnstile": "PASS",
            "challenge_page": "PASS",
            "jsd": "PASS",
            "interstitial": "PASS",
        },
    }
    value.update(overrides)
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def validate_arguments(candidate: Path, evidence_path: Path, output: Path) -> list[str]:
    return [
        "validate",
        "--candidate",
        str(candidate),
        "--evidence",
        str(evidence_path),
        "--target",
        "authorized-target",
        "--output",
        str(output),
    ]


def promote_arguments(state: Path, validation: Path, candidate: Path, evidence_path: Path) -> list[str]:
    return [
        "promote",
        "--state",
        str(state),
        "--validation",
        str(validation),
        "--candidate",
        str(candidate),
        "--evidence",
        str(evidence_path),
    ]


def test_cli_validate_consumes_evidence_and_promote_then_rollback(tmp_path: Path) -> None:
    candidate = candidate_directory(tmp_path / "candidate")
    evidence_path = native_evidence(tmp_path / "native.json")
    validation = tmp_path / "candidate-validation.json"
    state = tmp_path / "state.json"

    assert main(validate_arguments(candidate, evidence_path, validation)) == 0
    document = read_json(validation)
    assert document["status"] == "PASS"
    assert document["candidate_id"] == "12345678-1234-5678-1234-567812345678"
    assert document["capture"] == "PASS"
    assert document["native_acceptance"] == "PASS"
    assert document["negative_control"] == "PASS"
    assert len(document["profile_sha256"]) == 64
    assert len(document["answers_sha256"]) == 64
    assert document["manifest_sha256"] == hashlib.sha256(
        (candidate / "capture-manifest.json").read_bytes()
    ).hexdigest()
    assert "profile" not in document and "answers" not in document
    assert "test-answer" not in validation.read_text(encoding="utf-8")

    assert main(promote_arguments(state, validation, candidate, evidence_path)) == 0
    assert ReleaseGate(state).snapshot()["stable"] == document["candidate_id"]
    assert main(["rollback", "--state", str(state)]) == 1
    assert ReleaseGate(state).snapshot()["stable"] == document["candidate_id"]


def test_cli_validate_supports_protocol_subset_and_binds_evidence_digests(
    tmp_path: Path,
) -> None:
    candidate = candidate_directory(tmp_path / "candidate")
    evidence_path = native_evidence(
        tmp_path / "native.json", protocol_matrix={"turnstile": "PASS", "jsd": "PASS"}
    )
    output = tmp_path / "validation.json"
    arguments = validate_arguments(candidate, evidence_path, output)
    arguments.extend(("--required-protocols", "turnstile,jsd"))

    assert main(arguments) == 0
    document = read_json(output)
    assert set(document["protocol_matrix"]) == {"turnstile", "jsd"}
    evidence_path.write_text(
        json.dumps({"native_acceptance": "FAIL", "negative_control": "FAIL", "protocol_matrix": {}}),
        encoding="utf-8",
    )
    state = tmp_path / "state.json"
    assert main(promote_arguments(state, output, candidate, evidence_path)) == 2
    assert not state.exists()


@pytest.mark.parametrize(
    "binding",
    [
        {"target_id": "other-target"},
        {"capture_id": "00000000-0000-0000-0000-000000000000"},
        {"profile_sha256": "0" * 64},
        {"answers_sha256": "0" * 64},
        {"manifest_sha256": "0" * 64},
    ],
)
def test_cli_rejects_evidence_bound_to_another_target_or_candidate(
    tmp_path: Path, binding: dict[str, object]
) -> None:
    candidate = candidate_directory(tmp_path / "candidate")
    evidence_path = native_evidence(tmp_path / "native.json", **binding)
    output = tmp_path / "validation.json"
    assert main(validate_arguments(candidate, evidence_path, output)) == 2
    assert not output.exists()


def test_cli_legacy_three_field_native_evidence_fails_closed(tmp_path: Path) -> None:
    candidate = candidate_directory(tmp_path / "candidate")
    evidence_path = tmp_path / "native.json"
    evidence_path.write_text(
        json.dumps(
            {
                "native_acceptance": "PASS",
                "negative_control": "PASS",
                "protocol_matrix": evidence()["protocol_matrix"],
            }
        ),
        encoding="utf-8",
    )
    output = tmp_path / "validation.json"

    assert main(validate_arguments(candidate, evidence_path, output)) == 2
    assert not output.exists()


@pytest.mark.parametrize(
    "identity",
    ["target_id", "capture_id", "profile_sha256", "answers_sha256", "manifest_sha256"],
)
def test_cli_native_evidence_missing_identity_fails_closed(
    tmp_path: Path, identity: str
) -> None:
    candidate = candidate_directory(tmp_path / "candidate")
    evidence_path = native_evidence(tmp_path / "native.json")
    document = read_json(evidence_path)
    document.pop(identity)
    evidence_path.write_text(json.dumps(document), encoding="utf-8")
    output = tmp_path / "validation.json"

    assert main(validate_arguments(candidate, evidence_path, output)) == 2
    assert not output.exists()


def test_cli_validate_without_native_evidence_is_inconclusive_not_fake_pass(
    tmp_path: Path,
) -> None:
    candidate = candidate_directory(tmp_path / "candidate")
    output = tmp_path / "validation.json"
    state = tmp_path / "state.json"

    assert main(["validate", "--candidate", str(candidate), "--target", "authorized-target", "--output", str(output)]) == 1
    assert read_json(output)["native_acceptance"] == "INCONCLUSIVE"
    assert main(promote_arguments(state, output, candidate, candidate / "missing-evidence.json")) == 2
    assert not state.exists()
    assert main(["promote", "--state", str(state), "--validation", str(output), "--candidate", str(candidate)]) == 1
    snapshot = ReleaseGate(state).snapshot()
    assert snapshot["stable"] is None
    assert snapshot["rejected"] == "12345678-1234-5678-1234-567812345678"


def test_cli_failed_validation_rejects_without_downgrading_stable(tmp_path: Path) -> None:
    candidate = candidate_directory(tmp_path / "candidate")
    evidence_path = native_evidence(tmp_path / "native.json", native_acceptance="FAIL")
    output = tmp_path / "validation.json"
    state = tmp_path / "state.json"
    gate = ReleaseGate(state)
    gate.submit_candidate("old", evidence())
    gate.promote()
    gate.submit_candidate("current", evidence())
    gate.promote()

    assert main(validate_arguments(candidate, evidence_path, output)) == 1
    promote = promote_arguments(state, output, candidate, evidence_path)
    assert main(promote) == 1
    assert ReleaseGate(state).snapshot()["stable"] == "current"
    snapshot = ReleaseGate(state).snapshot()
    assert snapshot["stable"] == "current"
    assert snapshot["rejected"] == "12345678-1234-5678-1234-567812345678"
    with pytest.raises(SystemExit):
        main([*promote, "--on-failure", "rollback"])


@pytest.mark.parametrize("missing", ["capture-manifest.json", "profile.json", "answers.json"])
def test_cli_validate_missing_candidate_files_fails_closed(tmp_path: Path, missing: str) -> None:
    candidate = candidate_directory(tmp_path / "candidate")
    (candidate / missing).unlink()
    output = tmp_path / "validation.json"

    assert main(validate_arguments(candidate, native_evidence(tmp_path / "native.json"), output)) == 2
    assert not output.exists()


def test_cli_invalid_evidence_and_capture_do_not_write_validation(tmp_path: Path) -> None:
    candidate = candidate_directory(tmp_path / "candidate", capture_result="INCONCLUSIVE")
    output = tmp_path / "validation.json"
    evidence_path = native_evidence(tmp_path / "native.json")
    assert main(validate_arguments(candidate, evidence_path, output)) == 2
    assert not output.exists()

    candidate = candidate_directory(tmp_path / "other")
    evidence_path.write_text('{"native_acceptance": "PASS"}', encoding="utf-8")
    assert main(validate_arguments(candidate, evidence_path, output)) == 2
    assert not output.exists()


def test_cli_tampered_validation_and_changed_candidate_fail_closed(tmp_path: Path) -> None:
    candidate = candidate_directory(tmp_path / "candidate")
    evidence_path = native_evidence(tmp_path / "native.json")
    output = tmp_path / "validation.json"
    state = tmp_path / "state.json"
    assert main(validate_arguments(candidate, evidence_path, output)) == 0
    document = read_json(output)
    document["native_acceptance"] = "FAIL"
    output.write_text(json.dumps(document), encoding="utf-8")

    assert main(promote_arguments(state, output, candidate, evidence_path)) == 2
    assert not state.exists()
    assert main(validate_arguments(candidate, evidence_path, output)) == 0
    (candidate / "profile.json").write_text('{"fingerprint": "changed"}', encoding="utf-8")
    assert main(promote_arguments(state, output, candidate, evidence_path)) == 2
    assert not state.exists()


@pytest.mark.parametrize("mutation", ["deleted", "replaced"])
def test_cli_manifest_deleted_or_replaced_after_validation_fails_closed(
    tmp_path: Path, mutation: str
) -> None:
    candidate = candidate_directory(tmp_path / "candidate")
    evidence_path = native_evidence(tmp_path / "native.json")
    output = tmp_path / "validation.json"
    state = tmp_path / "state.json"
    assert main(validate_arguments(candidate, evidence_path, output)) == 0
    manifest_path = candidate / "capture-manifest.json"
    if mutation == "deleted":
        manifest_path.unlink()
    else:
        manifest = read_json(manifest_path)
        manifest["version"] = "0.2.1"
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    assert main(promote_arguments(state, output, candidate, evidence_path)) == 2
    assert not state.exists()


@pytest.mark.parametrize("mutation", ["target", "capture", "pass"])
def test_cli_promote_rechecks_manifest_target_capture_and_pass(
    tmp_path: Path, mutation: str
) -> None:
    candidate = candidate_directory(tmp_path / "candidate")
    evidence_path = native_evidence(tmp_path / "native.json")
    output = tmp_path / "validation.json"
    state = tmp_path / "state.json"
    assert main(validate_arguments(candidate, evidence_path, output)) == 0
    manifest_path = candidate / "capture-manifest.json"
    manifest = read_json(manifest_path)
    if mutation == "target":
        manifest["target"]["id"] = "other-target"
    elif mutation == "capture":
        manifest["capture_id"] = "00000000-0000-0000-0000-000000000000"
    else:
        manifest["capture"] = {"success": False, "oracle_result": "FAIL"}
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    # Keep the digest and validation hash current so only promote's own
    # manifest target/capture/PASS checks can reject these replacements.
    validation = read_json(output)
    validation["manifest_sha256"] = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
    unsigned = {key: value for key, value in validation.items() if key != "validation_hash"}
    validation["validation_hash"] = hashlib.sha256(
        json.dumps(
            unsigned, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    ).hexdigest()
    output.write_text(json.dumps(validation), encoding="utf-8")

    assert main(promote_arguments(state, output, candidate, evidence_path)) == 2
    assert not state.exists()


def test_cli_missing_evidence_and_empty_protocols_fail_without_output(tmp_path: Path) -> None:
    candidate = candidate_directory(tmp_path / "candidate")
    output = tmp_path / "validation.json"
    arguments = validate_arguments(candidate, tmp_path / "missing.json", output)
    assert main(arguments) == 2
    assert not output.exists()
    arguments = validate_arguments(candidate, native_evidence(tmp_path / "native.json"), output)
    arguments.extend(("--required-protocols", ","))
    assert main(arguments) == 2
    assert not output.exists()


def test_cli_rollback_restores_previous_and_repeated_call_is_safe(tmp_path: Path) -> None:
    state = tmp_path / "state.json"
    gate = ReleaseGate(state)
    for name in ("old", "current"):
        gate.submit_candidate(name, evidence())
        gate.promote()

    assert main(["rollback", "--state", str(state)]) == 0
    before = state.read_bytes()
    assert ReleaseGate(state).snapshot()["stable"] == "old"
    assert main(["rollback", "--state", str(state)]) == 1
    assert state.read_bytes() == before


def test_module_entrypoint_executes_offline(tmp_path: Path) -> None:
    candidate = candidate_directory(tmp_path / "candidate")
    evidence_path = native_evidence(tmp_path / "native.json")
    output = tmp_path / "validation.json"
    environment = dict(__import__("os").environ)
    environment["PYTHONPATH"] = str(Path(__file__).resolve().parent.parent / "python")

    result = subprocess.run(
        [sys.executable, "-m", "cfsolve_auto.maintenance.release_gate", *validate_arguments(candidate, evidence_path, output)],
        capture_output=True,
        text=True,
        env=environment,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    assert read_json(output)["status"] == "PASS"
    assert json.loads(result.stdout)["status"] == "PASS"
