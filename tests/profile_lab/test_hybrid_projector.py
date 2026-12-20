from __future__ import annotations

import base64
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

from tools.profile_lab import hybrid_projector

ROOT = Path(__file__).resolve().parents[2]
CAPTURE = ROOT / ".agents" / "differential" / "direct-vm" / "cdp_hybrid_v3.py"
SPEC = importlib.util.spec_from_file_location("cdp_hybrid_v3_for_projection_tests", CAPTURE)
assert SPEC is not None and SPEC.loader is not None
hybrid_v3 = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = hybrid_v3
SPEC.loader.exec_module(hybrid_v3)

SHA = "9c1c92258bd54946a081079a7744e62b684077abcabb69ab2b16a311b1bc4554"
PROGRAM = bytes(range(256)) * 2
PROGRAM_B64 = base64.b64encode(PROGRAM).decode("ascii")


def _snapshot(**changes: object) -> hybrid_v3.CorrectedSnapshot:
    values: dict[str, object] = {
        "program_bytes_base64": PROGRAM_B64,
        "program_length": len(PROGRAM),
        "numeric_key": 190,
        "opcode": 43,
        "table_name": "wH",
        "gbb_caller_name": "tV",
        "gbb_site": 198599,
        "pc_transitions": [90, 133],
        "key_transitions": [38791, 3],
        "source": "hybrid",
    }
    values.update(changes)
    return hybrid_v3.CorrectedSnapshot(**values)  # type: ignore[arg-type]


def test_corrected_snapshot_projects_to_native_replay_shape() -> None:
    native = hybrid_projector.project(_snapshot(), source_sha256=SHA)

    assert native == {
        "artifact": {
            "sha256": SHA,
            "program_decoded_bytes": 512,
            "program_fnv1a64": "9432c6144eb04925",
        },
        "program_table_base64": PROGRAM_B64,
        "gbb_entry": {"qab": 190},
        "first_opcode": 43,
    }
    assert base64.b64decode(native["program_table_base64"], validate=True) == PROGRAM


def test_projector_accepts_corrected_snapshot_mapping() -> None:
    native = hybrid_projector.project(
        {
            "program_bytes_base64": PROGRAM_B64,
            "program_length": len(PROGRAM),
            "numeric_key": 190,
            "opcode": 43,
        },
        source_sha256=SHA,
    )
    assert native["gbb_entry"] == {"qab": 190}


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"program_length": 511}, "length"),
        ({"program_bytes_base64": "not base64!"}, "base64"),
        ({"numeric_key": 256}, "qab"),
        ({"numeric_key": True}, "qab"),
        ({"opcode": 256}, "opcode"),
        ({"opcode": True}, "opcode"),
    ],
)
def test_projector_rejects_invalid_native_fields(changes: dict[str, object], message: str) -> None:
    with pytest.raises(hybrid_projector.HybridProjectionError, match=message):
        hybrid_projector.project(_snapshot(**changes), source_sha256=SHA)


def test_projector_rejects_string_token_program_fallback() -> None:
    with pytest.raises(hybrid_projector.HybridProjectionError, match="typed-array|program"):
        hybrid_projector.project(
            _snapshot(program_bytes_base64=base64.b64encode(b"_71ba4ba2c86498").decode("ascii")),
            source_sha256=SHA,
        )


def test_projector_does_not_invent_dispatch_metadata() -> None:
    native = hybrid_projector.project(_snapshot(), source_sha256=SHA)
    assert "first_dispatch" not in native
    assert "table_name" not in native
    assert "gbb_caller_name" not in native


def test_cli_converts_real_corrected_hybrid_capture(tmp_path: Path) -> None:
    trace = {
        "events": [
            {"t": "caller", "name": "tV", "site": 198599, "args": [
                "object", {"type": "[object Uint8Array]", "length": len(PROGRAM), "base64": PROGRAM_B64},
                90, 38791, 190, False,
            ]},
            {"t": "caller", "name": "tV", "site": 198599, "args": [
                "object", {"type": "[object Uint8Array]", "length": len(PROGRAM), "base64": PROGRAM_B64},
                133, 3, 190, False,
            ]},
            {"t": "call", "table": "wH", "opcode": 43, "caller": "tV", "elementKind": "functions"},
            {"t": "call", "table": "wH", "opcode": 81, "caller": "tV", "elementKind": "functions"},
        ],
    }
    trace_path = tmp_path / "probe-trace.json"
    trace_path.write_text(json.dumps(trace), encoding="utf-8")
    source_path = tmp_path / "orchestrator.decoded.js"
    source_path.write_text("var x = (0, wH[43])(machine);", encoding="utf-8")
    corrected_path = tmp_path / "corrected-snapshot.json"
    native_path = tmp_path / "opcode43-snapshot.json"

    capture = subprocess.run(
        [sys.executable, str(CAPTURE), str(trace_path), "--orchestrator", str(source_path),
         "--output", str(corrected_path)],
        check=False, capture_output=True, text=True, timeout=30,
    )
    assert capture.returncode == 0, capture.stderr

    projection = subprocess.run(
        [sys.executable, "-m", "tools.profile_lab.hybrid_projector", str(corrected_path),
         str(source_path), "--output", str(native_path)],
        cwd=ROOT, check=False, capture_output=True, text=True, timeout=30,
    )
    assert projection.returncode == 0, projection.stderr
    native = json.loads(native_path.read_text(encoding="utf-8"))
    assert native["artifact"]["program_decoded_bytes"] == len(PROGRAM)
    assert native["gbb_entry"]["qab"] == 190
    assert native["first_opcode"] == 43
    assert PROGRAM_B64 not in projection.stdout
