"""Bounded, offline validation for the Gate 0 saved-fixture manifest.

The manifest contains only identities, hashes, sizes, stage expectations, and
references to independent evidence. Raw challenge inputs remain in their local
reference/capture roots and are never emitted by this module.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Mapping

MAX_MANIFEST_BYTES = 1 * 1024 * 1024
MAX_SOURCE_BYTES = 2 * 1024 * 1024
MAX_PROGRAM_ARTIFACT_BYTES = 4 * 1024 * 1024
MAX_PROGRAM_BYTES = 1 * 1024 * 1024
MAX_ORACLE_BYTES = 4 * 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_FIXTURES = 32
MAX_ORACLES_PER_FIXTURE = 4

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_FNV64 = re.compile(r"^[0-9a-f]{16}$")
_BUILD = re.compile(r"^(?:native-live(?:[1-9]|1[0-3])|buytea-current)$")
_STAGE = re.compile(r"^[a-z][a-z0-9_]{2,63}$")
_PLACEHOLDER = re.compile(r"(?:\{\{|\bplaceholder\b|\bchangeme\b|\btodo\b)", re.IGNORECASE)
_FORBIDDEN_KEYS = {
    "cookie", "cookies", "token", "tokens", "secret", "secrets",
    "raw", "raw_payload", "payload", "payloads", "source_text",
    "program_base64", "authorization", "set_cookie",
}


@dataclass(frozen=True)
class ValidationReport:
    """Summary safe to print; errors never contain artifact contents."""

    validated_fixtures: int
    total_bytes_read: int
    errors: tuple[str, ...]


class _Budget:
    def __init__(self) -> None:
        self.total = 0

    def read(self, path: Path, limit: int, label: str, errors: list[str]) -> bytes | None:
        try:
            size = path.stat().st_size
        except OSError:
            errors.append(f"{label}: file is missing")
            return None
        if size > limit:
            errors.append(f"{label}: file exceeds the {limit}-byte bound")
            return None
        if self.total + size > MAX_TOTAL_BYTES:
            errors.append(f"{label}: aggregate read exceeds the {MAX_TOTAL_BYTES}-byte bound")
            return None
        try:
            data = path.read_bytes()
        except OSError:
            errors.append(f"{label}: file cannot be read")
            return None
        self.total += len(data)
        if len(data) != size:
            errors.append(f"{label}: file changed while being read")
            return None
        return data


def fnv1a64(data: bytes) -> int:
    """Return the FNV-1a 64-bit digest of decoded program bytes."""

    value = 0xCBF29CE484222325
    for byte in data:
        value ^= byte
        value = (value * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return value


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _safe_relative(value: Any) -> bool:
    if not isinstance(value, str) or not value or "\\" in value or ":" in value:
        return False
    path = PurePosixPath(value)
    return not path.is_absolute() and ".." not in path.parts and "." not in path.parts


def _resolve(ref: Any, roots: Mapping[str, Path], label: str, errors: list[str]) -> Path | None:
    if not isinstance(ref, dict):
        errors.append(f"{label}: artifact reference must be an object")
        return None
    root_name = ref.get("root")
    if root_name not in roots:
        errors.append(f"{label}: unknown artifact root")
        return None
    if not _safe_relative(ref.get("path")):
        errors.append(f"{label}: artifact path must be a safe relative POSIX path")
        return None
    return roots[root_name] / PurePosixPath(ref["path"])


def _check_manifest_values(document: Any, errors: list[str], path: str = "manifest") -> None:
    if isinstance(document, dict):
        for key, value in document.items():
            if key in _FORBIDDEN_KEYS:
                errors.append(f"{path}: forbidden sensitive field {key!r}")
            _check_manifest_values(value, errors, f"{path}.{key}")
    elif isinstance(document, list):
        for index, value in enumerate(document):
            _check_manifest_values(value, errors, f"{path}[{index}]")
    elif isinstance(document, str) and _PLACEHOLDER.search(document):
        errors.append(f"{path}: placeholder value is not allowed")


def _validate_oracles(
    fixture: Mapping[str, Any],
    roots: Mapping[str, Path],
    budget: _Budget,
    errors: list[str],
    source_path: Path | None,
    program_path: Path | None,
) -> None:
    fixture_id = fixture.get("id", "<unknown>")
    oracles = fixture.get("oracles")
    if not isinstance(oracles, list) or not oracles or len(oracles) > MAX_ORACLES_PER_FIXTURE:
        errors.append(f"{fixture_id}: one to {MAX_ORACLES_PER_FIXTURE} independent oracles are required")
        return
    for index, oracle in enumerate(oracles):
        label = f"{fixture_id}.oracles[{index}]"
        path = _resolve(oracle, roots, label, errors)
        if path is None:
            continue
        if path in {source_path, program_path}:
            errors.append(f"{label}: oracle must be independent of source and program artifacts")
        data = budget.read(path, MAX_ORACLE_BYTES, label, errors)
        if data is None:
            continue
        expected_hash = oracle.get("sha256")
        if not isinstance(expected_hash, str) or not _SHA256.fullmatch(expected_hash):
            errors.append(f"{label}: malformed oracle SHA-256")
        elif _sha256(data) != expected_hash:
            errors.append(f"{label}: oracle SHA-256 mismatch (stale evidence)")
        marker = oracle.get("marker")
        if not isinstance(marker, str) or not marker or len(marker.encode("utf-8")) > 200:
            errors.append(f"{label}: oracle marker must be a short nonempty string")
        else:
            try:
                marker_bytes = marker.encode("ascii")
            except UnicodeEncodeError:
                errors.append(f"{label}: oracle marker must be ASCII")
            else:
                if marker_bytes not in data:
                    errors.append(f"{label}: independent oracle marker is absent")


def _validate_fixture(
    fixture: Any,
    roots: Mapping[str, Path],
    budget: _Budget,
    errors: list[str],
) -> None:
    if not isinstance(fixture, dict):
        errors.append("fixture: entry must be an object")
        return
    fixture_id = fixture.get("id")
    if not isinstance(fixture_id, str) or not _BUILD.fullmatch(fixture_id):
        errors.append("fixture: invalid or unsupported id")
        return
    if fixture.get("build") != fixture_id:
        errors.append(f"{fixture_id}: build must exactly match the saved build id")
    route = fixture.get("route")
    if not isinstance(route, str) or not route.startswith("/") or "://" in route or "?" in route or "#" in route:
        errors.append(f"{fixture_id}: route must be a path without authority, query, or fragment")

    expected = fixture.get("expected")
    if not isinstance(expected, dict) or not isinstance(expected.get("stage"), str) or not _STAGE.fullmatch(expected["stage"]):
        errors.append(f"{fixture_id}: expected stage is missing or malformed")
    if not isinstance(expected, dict) or expected.get("outcome") not in {"pass", "fail", "http_400", "observed"}:
        errors.append(f"{fixture_id}: expected outcome is missing or unsupported")

    source_path = _resolve(fixture.get("source"), roots, f"{fixture_id}.source", errors)
    if source_path is not None:
        source = fixture["source"]
        data = budget.read(source_path, MAX_SOURCE_BYTES, f"{fixture_id}.source", errors)
        if data is not None:
            if source.get("bytes") != len(data):
                errors.append(f"{fixture_id}.source: source byte length mismatch")
            expected_hash = source.get("sha256")
            if not isinstance(expected_hash, str) or not _SHA256.fullmatch(expected_hash):
                errors.append(f"{fixture_id}.source: malformed source SHA-256")
            elif _sha256(data) != expected_hash:
                errors.append(f"{fixture_id}.source: source SHA-256 mismatch (stale source)")
            if not data.strip():
                errors.append(f"{fixture_id}.source: source is empty or placeholder")

    program_ref = fixture.get("program")
    program_path = _resolve(program_ref, roots, f"{fixture_id}.program", errors)
    if program_path is not None:
        artifact = budget.read(program_path, MAX_PROGRAM_ARTIFACT_BYTES, f"{fixture_id}.program", errors)
        if artifact is not None:
            artifact_hash = program_ref.get("artifact_sha256")
            if not isinstance(artifact_hash, str) or not _SHA256.fullmatch(artifact_hash):
                errors.append(f"{fixture_id}.program: malformed program artifact SHA-256")
            elif _sha256(artifact) != artifact_hash:
                errors.append(f"{fixture_id}.program: program artifact SHA-256 mismatch (stale program)")
            encoding = program_ref.get("encoding")
            encoded: bytes | None = None
            if encoding == "base64":
                encoded = artifact
            elif encoding == "base64-json-field":
                try:
                    container = json.loads(artifact.decode("utf-8"))
                    field = program_ref.get("field")
                    if not isinstance(field, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", field):
                        raise ValueError("invalid field")
                    value = container[field]
                    if not isinstance(value, str):
                        raise ValueError("field is not a string")
                    encoded = value.encode("ascii")
                except (ValueError, UnicodeError, json.JSONDecodeError, KeyError):
                    errors.append(f"{fixture_id}.program: JSON Base64 field cannot be read")
            elif encoding == "base64-source-literals":
                try:
                    source_text = artifact.decode("utf-8")
                except UnicodeError:
                    errors.append(f"{fixture_id}.program: source is not UTF-8")
                else:
                    candidates = [
                        match.group(1).encode("ascii")
                        for match in re.finditer(r"`([A-Za-z0-9+/=]{40000,60000})`", source_text)
                    ]
                    unique = {candidate for candidate in candidates}
                    if len(unique) != 1 or len(candidates) != program_ref.get("literal_count"):
                        errors.append(f"{fixture_id}.program: source literals are missing or ambiguous")
                    else:
                        encoded = candidates[0]
                        if program_ref.get("literal_chars") != len(encoded):
                            errors.append(f"{fixture_id}.program: literal character length mismatch")
                        literal_hash = program_ref.get("literal_sha256")
                        if not isinstance(literal_hash, str) or not _SHA256.fullmatch(literal_hash):
                            errors.append(f"{fixture_id}.program: malformed literal SHA-256")
                        elif _sha256(encoded) != literal_hash:
                            errors.append(f"{fixture_id}.program: literal SHA-256 mismatch")
            else:
                errors.append(f"{fixture_id}.program: unsupported program encoding")
            if encoded is not None:
                if len(encoded) > (MAX_PROGRAM_BYTES * 4 // 3 + 4):
                    errors.append(f"{fixture_id}.program: encoded program exceeds the bounded size")
                else:
                    try:
                        decoded = base64.b64decode(encoded, validate=True)
                    except (binascii.Error, ValueError):
                        errors.append(f"{fixture_id}.program: invalid strict Base64 program")
                    else:
                        if base64.b64encode(decoded) != encoded:
                            errors.append(f"{fixture_id}.program: noncanonical Base64 program")
                        if len(decoded) > MAX_PROGRAM_BYTES:
                            errors.append(f"{fixture_id}.program: decoded program exceeds the bounded size")
                        if program_ref.get("decoded_bytes") != len(decoded):
                            errors.append(f"{fixture_id}.program: decoded length mismatch")
                        decoded_hash = program_ref.get("decoded_sha256")
                        if not isinstance(decoded_hash, str) or not _SHA256.fullmatch(decoded_hash):
                            errors.append(f"{fixture_id}.program: malformed decoded program SHA-256")
                        elif _sha256(decoded) != decoded_hash:
                            errors.append(f"{fixture_id}.program: decoded program SHA-256 mismatch")
                        expected_fnv = program_ref.get("fnv1a64")
                        if not isinstance(expected_fnv, str) or not _FNV64.fullmatch(expected_fnv):
                            errors.append(f"{fixture_id}.program: malformed FNV-1a64")
                        elif f"{fnv1a64(decoded):016x}" != expected_fnv:
                            errors.append(f"{fixture_id}.program: FNV-1a64 mismatch")
                        if not decoded or len(set(decoded)) == 1:
                            errors.append(f"{fixture_id}.program: decoded program is empty or placeholder")

    _validate_oracles(fixture, roots, budget, errors, source_path, program_path)


def _validate_coverage(document: Mapping[str, Any], errors: list[str]) -> None:
    required = document.get("required_live_builds")
    if not isinstance(required, list) or not required or any(type(number) is not int or number < 1 for number in required):
        errors.append("manifest: required_live_builds must be a nonempty list of positive integers")
        return
    if len(required) != len(set(required)):
        errors.append("manifest: required_live_builds contains duplicates")
    fixtures = document.get("fixtures")
    missing = document.get("missing")
    if not isinstance(fixtures, list) or len(fixtures) > MAX_FIXTURES:
        errors.append(f"manifest: fixtures must be a list of at most {MAX_FIXTURES} entries")
        return
    if not isinstance(missing, list):
        errors.append("manifest: missing must be a list")
        return
    present = [fixture.get("build") for fixture in fixtures if isinstance(fixture, dict)]
    absent = [item.get("build") for item in missing if isinstance(item, dict)]
    if len(present) != len(set(present)) or len(absent) != len(set(absent)):
        errors.append("manifest: duplicate fixture or missing build")
    for number in required:
        build = f"native-live{number}"
        if (build in present) == (build in absent):
            errors.append(f"manifest: {build} must appear in exactly one of fixtures or missing")
    for item in missing:
        if not isinstance(item, dict) or not isinstance(item.get("build"), str):
            errors.append("manifest: malformed missing-build entry")
        elif not isinstance(item.get("reason"), str) or not item["reason"].strip():
            errors.append(f"manifest: {item['build']} needs an explicit missing reason")


def validate_manifest_document(
    document: Mapping[str, Any],
    *,
    reference_root: Path | None = None,
    capture_root: Path | None = None,
) -> ValidationReport:
    """Validate a parsed manifest using only local, bounded file reads."""

    errors: list[str] = []
    budget = _Budget()
    if not isinstance(document, dict):
        return ValidationReport(0, 0, ("manifest: top level must be an object",))
    if document.get("schema_version") != 1:
        errors.append("manifest: unsupported schema_version")
    if not isinstance(document.get("manifest_id"), str) or not document["manifest_id"].strip():
        errors.append("manifest: manifest_id is required")
    _check_manifest_values(document, errors)
    _validate_coverage(document, errors)
    fixtures = document.get("fixtures")
    if isinstance(fixtures, list):
        for identity_key, label in (("source", "source"), ("program", "decoded program")):
            seen: dict[str, str] = {}
            for fixture in fixtures:
                if not isinstance(fixture, dict) or not isinstance(fixture.get("id"), str):
                    continue
                identity = fixture.get(identity_key, {})
                digest = identity.get("sha256") if identity_key == "source" else identity.get("decoded_sha256")
                if not isinstance(digest, str):
                    continue
                if digest in seen:
                    errors.append(f"{fixture['id']}: duplicate {label} identity with {seen[digest]}")
                else:
                    seen[digest] = fixture["id"]
    roots = {
        "reference": Path(reference_root) if reference_root is not None else Path(r"E:\code\cfsolve"),
        "capture": Path(capture_root) if capture_root is not None else Path(r"E:\code\cfsolve-auto"),
    }
    fixtures = document.get("fixtures")
    if isinstance(fixtures, list):
        for fixture in fixtures[:MAX_FIXTURES]:
            _validate_fixture(fixture, roots, budget, errors)
    missing = document.get("missing")
    if isinstance(missing, list):
        for item in missing:
            if not isinstance(item, dict):
                continue
            build = item.get("build", "<unknown>")
            absent = item.get("required_absent", [])
            if not isinstance(absent, list):
                errors.append(f"{build}: required_absent must be a list")
            else:
                for ref in absent:
                    path = _resolve(ref, roots, f"{build}.required_absent", errors)
                    if path is not None and path.exists():
                        errors.append(f"{build}: required-absent artifact now exists; reclassify the build")
            if "oracles" in item:
                _validate_oracles(item, roots, budget, errors, None, None)
    return ValidationReport(len(fixtures) if isinstance(fixtures, list) else 0, budget.total, tuple(errors))


def validate_manifest(
    path: Path,
    *,
    reference_root: Path | None = None,
    capture_root: Path | None = None,
) -> ValidationReport:
    """Read and validate one manifest without network or subprocess execution."""

    budget = _Budget()
    errors: list[str] = []
    data = budget.read(Path(path), MAX_MANIFEST_BYTES, "manifest", errors)
    if data is None:
        return ValidationReport(0, budget.total, tuple(errors))
    try:
        document = json.loads(data.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        return ValidationReport(0, budget.total, ("manifest: invalid UTF-8 JSON",))
    report = validate_manifest_document(document, reference_root=reference_root, capture_root=capture_root)
    return ValidationReport(report.validated_fixtures, budget.total + report.total_bytes_read, report.errors)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--reference-root", type=Path)
    parser.add_argument("--capture-root", type=Path)
    args = parser.parse_args()
    report = validate_manifest(args.manifest, reference_root=args.reference_root, capture_root=args.capture_root)
    summary = {
        "status": "ok" if not report.errors else "failed",
        "validated_fixtures": report.validated_fixtures if not report.errors else 0,
        "total_bytes_read": report.total_bytes_read,
        "error_count": len(report.errors),
        "errors": list(report.errors),
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if not report.errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
