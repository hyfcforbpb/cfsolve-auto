"""A small, atomic JSON state machine for promoting verified candidates.

Only opaque candidate identifiers and allowlisted PASS/FAIL/INCONCLUSIVE
results are accepted.  Evidence, paths, and secret material are never stored.
The SHA-256 digest covers the complete state except the digest itself.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any, Mapping, Sequence


class ReleaseGateError(Exception):
    """Base class for safe, local release-gate failures."""


class ValidationError(ReleaseGateError, ValueError):
    """An input or persisted field violates the public schema."""


class StateIntegrityError(ReleaseGateError):
    """A state file is malformed or its contents do not match its hash."""


_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_OUTCOMES = frozenset(("PASS", "FAIL", "INCONCLUSIVE"))
_CHECKS = ("capture", "native_acceptance", "negative_control")
_EVIDENCE_FIELDS = frozenset((*_CHECKS, "protocol_matrix"))
_STATE_FIELDS = frozenset(
    (
        "schema_version",
        "candidate",
        "candidate_eligible",
        "stable",
        "rejected",
        "previous_stable",
        "state_hash",
    )
)
_INITIAL = {
    "schema_version": 1,
    "candidate": None,
    "candidate_eligible": False,
    "stable": None,
    "rejected": None,
    "previous_stable": None,
}
_PROTOCOLS = frozenset(("turnstile", "challenge_page", "jsd", "interstitial"))
_NATIVE_IDENTITY_FIELDS = (
    "target_id",
    "capture_id",
    "profile_sha256",
    "answers_sha256",
    "manifest_sha256",
)
_NATIVE_RESULT_FIELDS = ("native_acceptance", "negative_control", "protocol_matrix")
_NATIVE_EVIDENCE_FIELDS = frozenset((*_NATIVE_IDENTITY_FIELDS, *_NATIVE_RESULT_FIELDS))
_VALIDATION_FIELDS = frozenset(
    (
        "schema_version",
        "candidate_id",
        "target_id",
        "capture_id",
        "status",
        "capture",
        "native_acceptance",
        "negative_control",
        "protocol_matrix",
        "required_protocols",
        "profile_sha256",
        "answers_sha256",
        "manifest_sha256",
        "evidence_sha256",
        "validation_hash",
    )
)


def _identifier(value: object, field: str) -> str:
    if not isinstance(value, str) or not _IDENTIFIER.fullmatch(value):
        raise ValidationError(f"{field} must be a safe, non-empty identifier")
    if value in (".", ".."):
        raise ValidationError(f"{field} must not be a path")
    return value


def _sha256(value: object, field: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ValidationError(f"{field} must be a lowercase SHA-256 digest")
    return value


def _optional_identifier(value: object, field: str) -> str | None:
    if value is None:
        return None
    return _identifier(value, field)


def _validate_evidence(evidence: object, required_protocols: frozenset[str] = _PROTOCOLS) -> dict[str, Any]:
    if not isinstance(evidence, Mapping):
        raise ValidationError("evidence must be a mapping")
    if set(evidence) != _EVIDENCE_FIELDS:
        raise ValidationError("evidence must contain exactly the required checks")
    result: dict[str, Any] = {}
    for check in _CHECKS:
        outcome = evidence[check]
        if not isinstance(outcome, str) or outcome not in _OUTCOMES:
            raise ValidationError(f"{check} has an invalid outcome")
        result[check] = outcome
    matrix = evidence["protocol_matrix"]
    if not required_protocols or not required_protocols <= _PROTOCOLS:
        raise ValidationError("required protocol matrix is empty or unsupported")
    if not isinstance(matrix, Mapping) or set(matrix) != required_protocols:
        raise ValidationError("protocol_matrix must contain exactly the required challenge protocols")
    result["protocol_matrix"] = {
        _identifier(protocol, "protocol name"): _outcome(outcome)
        for protocol, outcome in matrix.items()
    }
    return result


def _outcome(value: object) -> str:
    if not isinstance(value, str) or value not in _OUTCOMES:
        raise ValidationError("protocol matrix has an invalid outcome")
    return value


def _passes(evidence: Mapping[str, Any]) -> bool:
    return all(evidence[check] == "PASS" for check in _CHECKS) and all(
        outcome == "PASS" for outcome in evidence["protocol_matrix"].values()
    )


def _hash(state: Mapping[str, Any]) -> str:
    canonical = json.dumps(
        state, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


class ReleaseGate:
    """Persist candidate, stable, rejected, and previous-stable identifiers.

    Methods return whether a transition occurred.  A failing candidate is
    recorded as rejected; it never changes stable or previous_stable.
    Repeating an unavailable/no-op transition does not rewrite the file.
    """

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self._path = Path(path)
        self._state: dict[str, Any] = dict(_INITIAL)
        if self._path.exists():
            self._state = self._read()

    def _read(self) -> dict[str, Any]:
        try:
            document = json.loads(self._path.read_text(encoding="utf-8"))
            if not isinstance(document, dict) or set(document) != _STATE_FIELDS:
                raise ValidationError("invalid state schema")
            if document["schema_version"] != 1 or isinstance(
                document["schema_version"], bool
            ):
                raise ValidationError("unsupported state schema")
            digest = document["state_hash"]
            if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise ValidationError("invalid state hash")
            state = {key: value for key, value in document.items() if key != "state_hash"}
            if not hmac.compare_digest(digest, _hash(state)):
                raise StateIntegrityError("state hash mismatch")
            for field in ("candidate", "stable", "rejected", "previous_stable"):
                state[field] = _optional_identifier(state[field], field)
            if not isinstance(state["candidate_eligible"], bool):
                raise ValidationError("candidate_eligible must be a boolean")
            if state["candidate"] is None and state["candidate_eligible"]:
                raise ValidationError("an absent candidate cannot be eligible")
            if state["candidate"] is not None and state["rejected"] is not None:
                raise ValidationError("candidate and rejected are mutually exclusive")
            return state
        except StateIntegrityError:
            raise
        except (OSError, UnicodeError, json.JSONDecodeError, ValidationError, TypeError) as exc:
            raise StateIntegrityError("invalid release-gate state") from None

    def _write(self, state: Mapping[str, Any]) -> None:
        document = dict(state)
        document["state_hash"] = _hash(state)
        temporary: str | None = None
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            descriptor, temporary = tempfile.mkstemp(
                dir=self._path.parent, prefix=".release-gate-", suffix=".tmp"
            )
            with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
                json.dump(
                    document,
                    stream,
                    ensure_ascii=False,
                    sort_keys=True,
                    indent=2,
                    allow_nan=False,
                )
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self._path)
            temporary = None
        except (OSError, ValueError, TypeError) as exc:
            raise ReleaseGateError("could not atomically write release-gate state") from None
        finally:
            if temporary is not None:
                try:
                    os.unlink(temporary)
                except OSError:
                    pass

    def _commit(self, state: dict[str, Any]) -> None:
        self._write(state)
        self._state = state

    def snapshot(self) -> dict[str, Any]:
        """Return an independent, JSON-serializable view including its hash."""
        return {**self._state, "state_hash": _hash(self._state)}

    def submit_candidate(
        self,
        candidate_id: str,
        evidence: Mapping[str, Any],
        *,
        required_protocols: frozenset[str] = _PROTOCOLS,
    ) -> bool:
        """Validate and record a candidate without changing the stable release."""
        candidate = _identifier(candidate_id, "candidate")
        checked = _validate_evidence(evidence, required_protocols)
        eligible = _passes(checked)
        if (
            self._state["candidate"] == candidate
            and self._state["candidate_eligible"] == eligible
        ):
            return False
        state = dict(self._state)
        state.update(candidate=candidate, candidate_eligible=eligible, rejected=None)
        self._commit(state)
        return True

    def promote(self) -> bool:
        """Promote a fully passing candidate, retaining the old stable release."""
        candidate = self._state["candidate"]
        if candidate is None:
            return False
        if not self._state["candidate_eligible"]:
            state = dict(self._state)
            state.update(candidate=None, rejected=candidate)
            self._commit(state)
            return False
        state = dict(self._state)
        state.update(
            candidate=None,
            candidate_eligible=False,
            rejected=None,
            previous_stable=self._state["stable"],
            stable=candidate,
        )
        self._commit(state)
        return True

    def rollback(self) -> bool:
        """Atomically restore previous_stable; an empty history is a safe no-op."""
        previous = self._state["previous_stable"]
        if previous is None:
            return False
        state = dict(self._state)
        state.update(
            candidate=None,
            candidate_eligible=False,
            stable=previous,
            previous_stable=None,
        )
        self._commit(state)
        return True


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        raise ValidationError("missing or invalid JSON input") from None


def _file_digest(path: Path) -> str:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        raise ValidationError("missing candidate artifact") from None


def _candidate_manifest(candidate: Path) -> tuple[str, str, str]:
    """Read, validate, and hash the exact manifest bytes being checked."""
    try:
        contents = (candidate / "capture-manifest.json").read_bytes()
        manifest = json.loads(contents)
    except (OSError, UnicodeError, json.JSONDecodeError):
        raise ValidationError("missing or invalid capture manifest") from None
    if not isinstance(manifest, Mapping) or not isinstance(manifest.get("capture"), Mapping):
        raise ValidationError("invalid capture manifest")
    capture = manifest["capture"]
    if capture.get("success") is not True or capture.get("oracle_result") != "PASS":
        raise ValidationError("capture has not passed")
    candidate_id = _identifier(manifest.get("capture_id"), "capture_id")
    target = manifest.get("target")
    target_id = _identifier(target.get("id") if isinstance(target, Mapping) else None, "target_id")
    return target_id, candidate_id, hashlib.sha256(contents).hexdigest()


def _required_protocols(value: str | Sequence[str]) -> frozenset[str]:
    items = value.split(",") if isinstance(value, str) else value
    protocols = frozenset(item.strip() for item in items)
    if not protocols or not protocols <= _PROTOCOLS:
        raise ValidationError("required protocols must be a non-empty supported subset")
    return protocols


def _native_evidence(path: Path, required: frozenset[str]) -> dict[str, Any]:
    document = _read_json(path)
    if not isinstance(document, Mapping) or set(document) != _NATIVE_EVIDENCE_FIELDS:
        raise ValidationError("native evidence must contain exactly its identity and verified results")
    identity = {
        "target_id": _identifier(document["target_id"], "target_id"),
        "capture_id": _identifier(document["capture_id"], "capture_id"),
        "profile_sha256": _sha256(document["profile_sha256"], "profile_sha256"),
        "answers_sha256": _sha256(document["answers_sha256"], "answers_sha256"),
        "manifest_sha256": _sha256(document["manifest_sha256"], "manifest_sha256"),
    }
    results = {key: document[key] for key in _NATIVE_RESULT_FIELDS}
    checked = _validate_evidence({"capture": "PASS", **results}, required)
    return {**identity, **{key: checked[key] for key in _NATIVE_RESULT_FIELDS}}


def _validate_command(args: argparse.Namespace) -> int:
    candidate = Path(args.candidate)
    target_id, candidate_id, manifest_sha256 = _candidate_manifest(candidate)
    if args.target != target_id:
        raise ValidationError("candidate target does not match the requested target")
    required = _required_protocols(args.required_protocols)
    profile_sha256 = _file_digest(candidate / "profile.json")
    answers_sha256 = _file_digest(candidate / "answers.json")
    for name in ("profile.json", "answers.json"):
        if not isinstance(_read_json(candidate / name), dict):
            raise ValidationError("candidate profile and answers must be JSON objects")
    if args.evidence:
        evidence_path = Path(args.evidence)
        native = _native_evidence(evidence_path, required)
        if native["target_id"] != target_id or native["capture_id"] != candidate_id:
            raise ValidationError("native evidence belongs to a different target or capture")
        if (
            native["profile_sha256"] != profile_sha256
            or native["answers_sha256"] != answers_sha256
            or native["manifest_sha256"] != manifest_sha256
        ):
            raise ValidationError("native evidence belongs to different candidate artifacts")
        evidence_bytes = evidence_path.read_bytes()
    else:
        native = {
            "target_id": target_id,
            "capture_id": candidate_id,
            "profile_sha256": profile_sha256,
            "answers_sha256": answers_sha256,
            "manifest_sha256": manifest_sha256,
            "native_acceptance": "INCONCLUSIVE",
            "negative_control": "INCONCLUSIVE",
            "protocol_matrix": {protocol: "INCONCLUSIVE" for protocol in required},
        }
        evidence_bytes = b""
    if args.negative_control is not None and args.negative_control != native["negative_control"]:
        raise ValidationError("negative-control argument contradicts verified evidence")
    document = {
        "schema_version": 1,
        "candidate_id": candidate_id,
        "capture": "PASS",
        **native,
        "required_protocols": sorted(required),
        "profile_sha256": profile_sha256,
        "answers_sha256": answers_sha256,
        "evidence_sha256": hashlib.sha256(evidence_bytes).hexdigest(),
    }
    document["status"] = "PASS" if _passes(document) else "FAIL"
    document["validation_hash"] = _hash(document)
    _atomic_json(Path(args.output), document)
    _emit(document)
    return 0 if document["status"] == "PASS" else 1


def _validation(path: Path) -> dict[str, Any]:
    document = _read_json(path)
    if not isinstance(document, dict) or set(document) != _VALIDATION_FIELDS:
        raise ValidationError("invalid candidate validation schema")
    digest = document["validation_hash"]
    unsigned = {key: value for key, value in document.items() if key != "validation_hash"}
    if not isinstance(digest, str) or not hmac.compare_digest(digest, _hash(unsigned)):
        raise StateIntegrityError("candidate validation hash mismatch")
    _identifier(document["candidate_id"], "candidate_id")
    _identifier(document["target_id"], "target_id")
    _identifier(document["capture_id"], "capture_id")
    required = _required_protocols(document["required_protocols"])
    checked = _validate_evidence({key: document[key] for key in _EVIDENCE_FIELDS}, required)
    if document["status"] != ("PASS" if _passes(checked) else "FAIL"):
        raise ValidationError("candidate validation status is inconsistent")
    for field in ("profile_sha256", "answers_sha256", "manifest_sha256", "evidence_sha256"):
        if not isinstance(document[field], str) or not re.fullmatch(r"[0-9a-f]{64}", document[field]):
            raise ValidationError("invalid validation digest")
    if document["schema_version"] != 1 or isinstance(document["schema_version"], bool):
        raise ValidationError("unsupported validation schema")
    return document


def _promote_command(args: argparse.Namespace) -> int:
    validation = _validation(Path(args.validation))
    if not args.candidate or (validation["status"] == "PASS" and not args.evidence):
        raise ValidationError("promote requires candidate and verified evidence locations")
    candidate = Path(args.candidate)
    target_id, capture_id, manifest_sha256 = _candidate_manifest(candidate)
    if (
        target_id != validation["target_id"]
        or capture_id != validation["capture_id"]
        or capture_id != validation["candidate_id"]
    ):
        raise StateIntegrityError("candidate manifest identity changed after validation")
    if manifest_sha256 != validation["manifest_sha256"]:
        raise StateIntegrityError("candidate manifest changed after validation")
    for name, field in (("profile.json", "profile_sha256"), ("answers.json", "answers_sha256")):
        if _file_digest(candidate / name) != validation[field]:
            raise StateIntegrityError("candidate artifact changed after validation")
    if args.evidence:
        if _file_digest(Path(args.evidence)) != validation["evidence_sha256"]:
            raise StateIntegrityError("native evidence changed after validation")
    elif validation["evidence_sha256"] != hashlib.sha256(b"").hexdigest():
        raise ValidationError("verified native evidence is required")
    gate = ReleaseGate(args.state)
    gate.submit_candidate(
        validation["candidate_id"],
        {key: validation[key] for key in _EVIDENCE_FIELDS},
        required_protocols=frozenset(validation["required_protocols"]),
    )
    promoted = gate.promote()
    _emit(gate.snapshot())
    return 0 if promoted else 1


def _atomic_json(path: Path, document: Mapping[str, Any]) -> None:
    temporary: str | None = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix=".validation-", suffix=".tmp")
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            json.dump(document, stream, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        temporary = None
    except (OSError, TypeError, ValueError):
        raise ReleaseGateError("could not atomically write candidate validation") from None
    finally:
        if temporary is not None:
            try:
                os.unlink(temporary)
            except OSError:
                pass


def _emit(document: Mapping[str, Any]) -> None:
    json.dump(document, sys.stdout, ensure_ascii=False, sort_keys=True, indent=2)
    sys.stdout.write("\n")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Offline candidate validation and release gate")
    commands = parser.add_subparsers(dest="command", required=True)
    validate = commands.add_parser("validate")
    validate.add_argument("--candidate", required=True)
    validate.add_argument("--evidence", help="Already verified native acceptance JSON")
    validate.add_argument("--target", required=True, help="Authorized target ID bound to the evidence")
    validate.add_argument("--required-protocols", default=",".join(sorted(_PROTOCOLS)))
    validate.add_argument("--negative-control", choices=sorted(_OUTCOMES))
    validate.add_argument("--output", required=True)
    validate.set_defaults(func=_validate_command)
    promote = commands.add_parser("promote")
    promote.add_argument("--state", required=True)
    promote.add_argument("--validation", required=True)
    promote.add_argument("--candidate", help="Candidate directory whose artifacts were validated")
    promote.add_argument("--evidence", help="Native evidence consumed by validate")
    promote.set_defaults(func=_promote_command)
    rollback = commands.add_parser("rollback")
    rollback.add_argument("--state", required=True)
    rollback.set_defaults(func=_rollback_command)
    return parser


def _rollback_command(args: argparse.Namespace) -> int:
    gate = ReleaseGate(args.state)
    restored = gate.rollback()
    _emit(gate.snapshot())
    return 0 if restored else 1


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except ReleaseGateError as error:
        _emit({"status": "ERROR", "error": str(error)})
        return 2


if __name__ == "__main__":
    sys.exit(main())
