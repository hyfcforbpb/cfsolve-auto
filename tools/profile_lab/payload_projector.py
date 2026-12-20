"""Project a raw ``chrome-state.json`` capture into the ``payload-snapshot.json``
shape consumed by the differential verdict tool.

Maintenance-only, offline, pure. Reads the raw capture produced by
``cdp_state.py`` (which includes the send-anchor payload recorder) and emits
a bounded field-shape snapshot with no raw values, cookies, or secrets.

Snapshot shape::

    {
      "schema": "payload-snapshot-v1",
      "field_count": <int>,
      "fields": [
        {"index": <int>, "name": <str>, "type": <str>, "source": <str>},
        ...
      ]
    }

- ``name``: the property key as a string (e.g. ``"f0"``, ``"f1"``).
- ``type``: one of ``"string"``, ``"number"``, ``"boolean"``, ``"object"``,
  ``"array"``, ``"null"``, ``"undefined"``, ``"function"``.
- ``source``: a coarse provenance tag — ``"challenge_type"``, ``"timestamp"``,
  ``"constant"``, ``"vm_call"``, ``"opaque"``, ``"unknown"``.

The projector validates the raw capture structure and raises
``ProjectionError`` on any malformed input. No raw values are emitted.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

VALID_TYPES = frozenset({
    "string", "number", "boolean", "object", "array",
    "null", "undefined", "function",
})

VALID_SOURCES = frozenset({
    "challenge_type", "timestamp", "constant", "vm_call", "opaque", "unknown",
})


class ProjectionError(ValueError):
    """A required field is missing or has the wrong shape in the raw capture."""


def _require(mapping: Any, key: str, path: str) -> Any:
    if not isinstance(mapping, dict) or key not in mapping:
        raise ProjectionError(f"missing {path}.{key}")
    return mapping[key]


def _validate_field(field: Any, index: int) -> dict[str, Any]:
    """Validate and normalize a single field entry."""
    path = f"fields[{index}]"
    if not isinstance(field, dict):
        raise ProjectionError(f"{path} must be an object")

    name = _require(field, "name", path)
    if not isinstance(name, str):
        raise ProjectionError(f"{path}.name must be a string")

    type_ = _require(field, "type", path)
    if not isinstance(type_, str) or type_ not in VALID_TYPES:
        raise ProjectionError(f"{path}.type must be one of {sorted(VALID_TYPES)}")

    source = field.get("source", "unknown")
    if not isinstance(source, str) or source not in VALID_SOURCES:
        raise ProjectionError(f"{path}.source must be one of {sorted(VALID_SOURCES)}")

    return {"index": index, "name": name, "type": type_, "source": source}


def project(raw: dict[str, Any]) -> dict[str, Any]:
    """Build the payload snapshot from a raw ``chrome-state.json`` mapping.

    Raises ``ProjectionError`` if the capture is malformed or missing the
    send-anchor payload recorder data.
    """
    state = _require(raw, "state", "root")
    if state is None:
        raise ProjectionError("state is null; capture did not observe the VM")

    send_anchor = _require(state, "sendAnchor", "state")
    if send_anchor is None:
        raise ProjectionError("state.sendAnchor is null; no send anchor observed")

    payload = _require(send_anchor, "payload", "state.sendAnchor")
    if payload is None:
        raise ProjectionError("state.sendAnchor.payload is null")

    fields_raw = _require(payload, "fields", "state.sendAnchor.payload")
    if not isinstance(fields_raw, list):
        raise ProjectionError("state.sendAnchor.payload.fields must be a list")

    fields = [_validate_field(f, i) for i, f in enumerate(fields_raw)]

    return {
        "schema": "payload-snapshot-v1",
        "field_count": len(fields),
        "fields": fields,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("raw_state", type=Path, help="raw chrome-state.json from cdp_state.py")
    parser.add_argument("--output", "-o", type=Path, required=True, help="payload-snapshot.json to write")
    args = parser.parse_args()

    raw = json.loads(args.raw_state.read_text(encoding="utf-8"))
    snapshot = project(raw)
    args.output.write_text(json.dumps(snapshot, indent=2), encoding="utf-8")

    # Bounded console summary only; never echo raw values.
    print(json.dumps({
        "output": str(args.output),
        "field_count": snapshot["field_count"],
        "field_names": [f["name"] for f in snapshot["fields"]],
    }))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
