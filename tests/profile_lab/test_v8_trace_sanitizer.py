from __future__ import annotations

import json

import pytest

from tools.profile_lab import v8_trace_sanitizer as sanitizer


def _line(events: list[list[int]], truncated: bool = False, script_hash: str | None = None) -> str:
    payload = {'events': events, 'truncated': truncated}
    if script_hash is not None:
        payload['script_hash'] = script_hash
    return f"js: __CF_TRACE__{json.dumps(payload)}"


def test_valid_trace_summary_and_no_raw_log_text() -> None:
    scripts = sanitizer.parse_log(
        "js: console.log raw-cookie-value\n"
        + _line([[0, 2, 6, 123, 7, 1, 10], [1, 1, 6, 456, 3, 0, 20]], script_hash="a" * 64)
    )
    result = sanitizer.summary(scripts)
    assert result["script_summaries"][0]["script_hash"] == "a" * 64
    assert result["status"] == "OBSERVED"
    assert result["scripts"] == 1
    assert result["events"] == 2
    assert result["kind_counts"] == {"1": 1, "2": 1}
    assert result["first_event"] == [0, 2, 6, 123, 7, 1, 10]
    assert result["last_event"] == [1, 1, 6, 456, 3, 0, 20]
    assert result["last_events"] == [[0, 2, 6, 123, 7, 1, 10], [1, 1, 6, 456, 3, 0, 20]]
    assert result["script_summaries"][0]["last_event"] == [1, 1, 6, 456, 3, 0, 20]
    serialized = json.dumps(result)
    assert "raw-cookie-value" not in serialized
    assert "__CF_TRACE__" not in serialized


def test_missing_trace_fails_closed() -> None:
    with pytest.raises(sanitizer.TraceError):
        sanitizer.parse_log("js: console.log only")


def test_invalid_script_hash_fails_closed() -> None:
    with pytest.raises(sanitizer.TraceError):
        sanitizer.parse_log(_line([], script_hash="not-a-sha256"))


def test_bad_vocabulary_and_raw_values_rejected() -> None:
    with pytest.raises(sanitizer.TraceError):
        sanitizer.parse_log(_line([[0, 99, 6, 123, 7, 1, 10]]))
    with pytest.raises(sanitizer.TraceError):
        sanitizer.parse_log('js: __CF_TRACE__{"events":[["secret"],1],"truncated":false}')


def test_sequence_and_cap_are_enforced() -> None:
    with pytest.raises(sanitizer.TraceError):
        sanitizer.parse_log(_line([[1, 2, 6, 123, 7, 1, 10]]))
    with pytest.raises(sanitizer.TraceError):
        sanitizer.parse_log(_line([[0, 2, 6, 123, 7, 1, 10]] * (sanitizer.MAX_EVENTS + 1)))


def test_table_call_preserves_opcode_and_site() -> None:
    scripts = sanitizer.parse_log(_line([[0, 4, 5, 0, 37, 2, 379264]]))
    result = sanitizer.summary(scripts)
    assert result["kind_counts"] == {"4": 1}
    assert result["first_event"] == [0, 4, 5, 0, 37, 2, 379264]
    assert result["last_events"] == [[0, 4, 5, 0, 37, 2, 379264]]


def test_table_call_rejects_invalid_opcode() -> None:
    for opcode in (256, 0xFFFFFFFF):
        with pytest.raises(sanitizer.TraceError):
            sanitizer.parse_log(_line([[0, 4, 5, 0, opcode, 0, 379264]]))


def test_table_summary_is_bounded_and_sorted() -> None:
    events = []
    for index in range(18):
        site = 200 if index < 2 else 100 if index < 5 else 300 + index
        events.append([index, 4, 5, 0, index, 0, site])
    result = sanitizer.summary(sanitizer.parse_log(_line(events)))
    assert result["table_first_events"] == events[:16]
    assert result["table_last_events"] == events[-16:]
    assert result["table_sites"][:3] == [[100, 3], [200, 2], [305, 1]]
    assert len(result["table_sites"]) == 15


def test_table_summary_caps_sites_and_handles_empty_input() -> None:
    events = [[index, 4, 5, 0, 0, 0, 1000 - index] for index in range(21)]
    result = sanitizer.summary(sanitizer.parse_log(_line(events)))
    assert len(result["table_sites"]) == 20
    assert result["table_sites"][0] == [980, 1]
    assert result["table_sites"][-1] == [999, 1]
    empty = sanitizer.summary(sanitizer.parse_log(_line([])))
    assert empty["table_first_events"] == []
    assert empty["table_last_events"] == []
    assert empty["table_sites"] == []
