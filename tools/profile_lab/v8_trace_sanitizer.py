"""Validate and summarize maintenance-only V8 differential traces.

Raw V8 logs and scripts never leave the runner. Only fixed-shape integer events
and aggregate counts are printed. This module has no production runtime role.
"""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

MARKER = "__CF_TRACE__"
MAX_EVENTS = 50000
EVENT_KINDS = frozenset({1, 2, 3, 4})
VALUE_KINDS = frozenset(range(9))


class TraceError(ValueError):
    """The input contains no valid trace or violates the fixed event schema."""


def _event(value: Any) -> list[int]:
    if not isinstance(value, list) or len(value) != 7:
        raise TraceError("event shape")
    if any(type(item) is not int or item < 0 for item in value):
        raise TraceError("event integer")
    seq, kind, target, key, result, argc, site = value
    if kind not in EVENT_KINDS or target not in VALUE_KINDS:
        raise TraceError("event vocabulary")
    if (kind == 4 and result > 255) or (kind != 4 and result not in VALUE_KINDS):
        raise TraceError("event value")
    if key > 0xFFFFFFFF or argc > 64 or site > 0x7FFFFFFF:
        raise TraceError("event bounds")
    return [seq, kind, target, key, result, argc, site]


def parse_log(text: str) -> list[dict[str, Any]]:
    scripts: list[dict[str, Any]] = []
    for line in text.splitlines():
        if MARKER not in line:
            continue
        try:
            payload = json.loads(line.split(MARKER, 1)[1])
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise TraceError("trace json") from exc
        if not isinstance(payload, dict):
            raise TraceError("trace object")
        script_hash = payload.get("script_hash", "")
        if type(script_hash) is not str or (
            script_hash and re.fullmatch(r"[0-9a-f]{64}", script_hash) is None
        ):
            raise TraceError("script hash")
        events = payload.get("events")
        truncated = payload.get("truncated")
        if not isinstance(events, list) or len(events) > MAX_EVENTS or type(truncated) is not bool:
            raise TraceError("trace bounds")
        validated = [_event(event) for event in events]
        if [event[0] for event in validated] != list(range(len(validated))):
            raise TraceError("trace sequence")
        scripts.append({"script_hash": script_hash, "events": validated, "truncated": truncated})
    if not scripts:
        raise TraceError("trace missing")
    return scripts


def summary(scripts: list[dict[str, Any]]) -> dict[str, Any]:
    kinds = Counter(event[1] for script in scripts for event in script["events"])
    flattened = [event for script in scripts for event in script["events"]]
    table_events = [event for event in flattened if event[1] == 4]
    table_sites = Counter(event[6] for event in table_events)
    return {
        "status": "OBSERVED",
        "scripts": len(scripts),
        "events": len(flattened),
        "truncated": any(script["truncated"] for script in scripts),
        "kind_counts": {str(kind): kinds[kind] for kind in sorted(kinds)},
        "first_event": flattened[0] if flattened else None,
        "last_event": flattened[-1] if flattened else None,
        "last_events": flattened[-16:],
        "table_first_events": table_events[:16],
        "table_last_events": table_events[-16:],
        "table_sites": [
            [site, count]
            for site, count in sorted(table_sites.items(), key=lambda item: (-item[1], item[0]))[:20]
        ],
        "script_summaries": [
            {
                "script_hash": script["script_hash"],
                "events": len(script["events"]),
                "truncated": script["truncated"],
                "first_event": script["events"][0] if script["events"] else None,
                "last_event": script["events"][-1] if script["events"] else None,
            }
            for script in scripts
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("log", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        scripts = parse_log(args.log.read_text(encoding="utf-8"))
        if args.output:
            args.output.write_text(json.dumps({"scripts": scripts}, separators=(",", ":")), encoding="utf-8")
        print(json.dumps(summary(scripts), separators=(",", ":")))
        return 0
    except (TraceError, OSError):
        print('{"status":"FAILED","category":"invalid_trace"}')
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
