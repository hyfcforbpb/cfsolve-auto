from __future__ import annotations

import base64

import pytest

from tools.profile_lab import opcode43_projector as projector

SHA = "9c1c92258bd54946a081079a7744e62b684077abcabb69ab2b16a311b1bc4554"


def _raw() -> dict:
    program = bytes(range(256)) * 4  # 1024 synthetic bytes
    return {
        "target": "https://example.invalid",
        "intercepted_orchestrator": 1,
        "state": {
            "pV": {"argc": 5},
            "gbb": [{"pc": 1810324100, "qab": 218, "pab": 0}],
            "piEntry": {
                "tableLen": len(program),
                "tableBytes": {
                    "type": "[object Uint8Array]",
                    "length": len(program),
                    "base64": base64.b64encode(program).decode("ascii"),
                },
            },
            "piDispatch": {"opcode": 43},
            "pREntry": None,
            "pRDispatch": None,
        },
    }


def test_project_produces_native_replay_snapshot_shape() -> None:
    snapshot = projector.project(_raw(), source_sha256=SHA)
    assert snapshot["artifact"]["sha256"] == SHA
    assert snapshot["artifact"]["program_decoded_bytes"] == 1024
    assert snapshot["gbb_entry"] == {"pab_initial": 0, "qab": 218}
    assert snapshot["first_opcode"] == 43
    assert snapshot["first_dispatch"] == "pi"
    # round-trips to the exact program bytes
    decoded = base64.b64decode(snapshot["program_table_base64"])
    assert len(decoded) == 1024
    assert decoded[:4] == bytes([0, 1, 2, 3])
    # fingerprint is a 16-hex-digit string matching the decoded bytes
    fingerprint = snapshot["artifact"]["program_fnv1a64"]
    assert isinstance(fingerprint, str)
    assert len(fingerprint) == 16
    assert int(fingerprint, 16) == projector.fnv1a64(decoded)


def test_fnv1a64_matches_canonical_check_values() -> None:
    # Canonical FNV-1a 64 check values (verified against the FNV reference).
    assert projector.fnv1a64(b"") == 0xCBF29CE484222325  # offset basis
    assert projector.fnv1a64(b"a") == 0xAF63DC4C8601EC8C
    assert projector.fnv1a64(b"foobar") == 0x85944171F73967E8
    # "123456789" under the same offset/prime/wrapping as native_replay.rs.
    assert projector.fnv1a64(b"123456789") == 0x06D5573923C6CDFC


def test_fnv1a64_matches_native_replay_algorithm() -> None:
    # Reproduce native_replay.rs fnv1a64 independently: (h ^ byte) * prime,
    # wrapping 64-bit, offset basis 0xcbf29ce484222325, prime 0x100000001b3.
    def reference(data: bytes) -> int:
        h = 0xCBF29CE484222325
        for b in data:
            h = ((h ^ b) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
        return h

    for sample in (b"", b"\x00", bytes(range(256)), b"123456789"):
        assert projector.fnv1a64(sample) == reference(sample)


def test_project_rejects_length_mismatch() -> None:
    raw = _raw()
    # declare a tableLen that does not match the real decoded byte length
    raw["state"]["piEntry"]["tableLen"] = 999
    with pytest.raises(projector.ProjectionError, match="length"):
        projector.project(raw, source_sha256=SHA)


def test_project_rejects_invalid_base64() -> None:
    raw = _raw()
    raw["state"]["piEntry"]["tableBytes"]["base64"] = "!!!not-base64!!!"
    with pytest.raises(projector.ProjectionError, match="base64"):
        projector.project(raw, source_sha256=SHA)


def test_project_rejects_null_state() -> None:
    with pytest.raises(projector.ProjectionError):
        projector.project({"state": None}, source_sha256=SHA)


def test_project_rejects_missing_program_base64() -> None:
    raw = _raw()
    raw["state"]["piEntry"]["tableBytes"]["base64"] = ""
    with pytest.raises(projector.ProjectionError):
        projector.project(raw, source_sha256=SHA)


def test_project_rejects_empty_gbb() -> None:
    raw = _raw()
    raw["state"]["gbb"] = []
    with pytest.raises(projector.ProjectionError):
        projector.project(raw, source_sha256=SHA)


def test_project_requires_pab_even_when_qab_looks_like_an_entry_key() -> None:
    raw = _raw()
    del raw["state"]["gbb"][0]["pab"]
    raw["state"]["gbb"][0]["qab"] = 0
    with pytest.raises(projector.ProjectionError, match="pab"):
        projector.project(raw, source_sha256=SHA)


@pytest.mark.parametrize("pab", [None, True, "0"])
def test_project_rejects_non_integer_pab(pab: object) -> None:
    raw = _raw()
    raw["state"]["gbb"][0]["pab"] = pab
    with pytest.raises(projector.ProjectionError, match="pab"):
        projector.project(raw, source_sha256=SHA)


def test_project_treats_qab_as_optional_metadata() -> None:
    raw = _raw()
    del raw["state"]["gbb"][0]["qab"]
    snapshot = projector.project(raw, source_sha256=SHA)
    assert snapshot["gbb_entry"] == {"pab_initial": 0}


def test_project_rejects_null_pi_dispatch() -> None:
    raw = _raw()
    raw["state"]["piDispatch"] = None
    with pytest.raises(projector.ProjectionError):
        projector.project(raw, source_sha256=SHA)


def test_project_rejects_bad_table_len() -> None:
    raw = _raw()
    raw["state"]["piEntry"]["tableLen"] = 0
    with pytest.raises(projector.ProjectionError):
        projector.project(raw, source_sha256=SHA)


def test_project_rejects_missing_pi_entry() -> None:
    raw = _raw()
    del raw["state"]["piEntry"]
    with pytest.raises(projector.ProjectionError):
        projector.project(raw, source_sha256=SHA)
