import json

import pytest

from src.config.policy_models import Limits
from src.ingestion import decode_bytes, ingest_item, iter_items
from src.models.records import CallRecord, parse_timestamp
from src.models.results import Quarantined

L = Limits()


def ingest_all(text):
    return [ingest_item(i, L, "t") for i in iter_items(text)]


def good(**over):
    d = {"call_id": "C1", "timestamp": "2026-11-01T10:00:00Z", "transcript": [{"speaker": "agent", "text": "hi"}]}
    d.update(over)
    return d


def test_valid_record_roundtrip():
    [r] = ingest_all(json.dumps(good()))
    assert isinstance(r, CallRecord) and r.call_id == "C1" and r.agent_id == "unknown-agent"


@pytest.mark.parametrize("transcript", [[], [{"speaker": "agent", "text": ""}], [{"speaker": "agent", "text": "   "}]])
def test_empty_transcript_is_quarantined_not_safe(transcript):
    [r] = ingest_all(json.dumps(good(transcript=transcript)))
    assert isinstance(r, Quarantined) and r.error_type == "empty_transcript"


@pytest.mark.parametrize("cid", [None, "", "   ", True, "has space", "x" * 200, "bad/slash"])
def test_missing_or_invalid_call_id(cid):
    d = good(call_id=cid)
    [r] = ingest_all(json.dumps(d))
    assert isinstance(r, Quarantined) and r.error_type in ("missing_call_id", "invalid_call_id")


def test_call_id_key_absent():
    d = good(); del d["call_id"]
    [r] = ingest_all(json.dumps(d))
    assert isinstance(r, Quarantined) and r.error_type == "missing_call_id"


@pytest.mark.parametrize("ts", ["not-a-date", "2026-13-45T99:00:00Z", "", None, True, [], "1e999", "0000-01-01", 10 ** 22, float("inf") if False else "9" * 30])
def test_invalid_timestamps_quarantined(ts):
    [r] = ingest_all(json.dumps(good(timestamp=ts)))
    assert isinstance(r, Quarantined) and r.error_type == "invalid_timestamp"


def test_timestamp_normalisation_all_formats_agree():
    forms = ["2026-11-01T10:00:00Z", "2026-11-01T15:30:00+05:30", "2026-11-01 10:00:00", 1782900000 - 1782900000 + 1793527200,
             1793527200000, "1793527200"]
    got = {parse_timestamp(f).isoformat() for f in forms}
    assert got == {"2026-11-01T10:00:00+00:00"}


def test_malformed_json_lines_never_dropped():
    text = "\n".join([json.dumps(good(call_id="A")), '{"call_id": "B", "timest', "", "not json", json.dumps(good(call_id="C"))])
    out = ingest_all(text)
    assert len(out) == 4  # blank line skipped, everything else accounted for
    assert [type(o).__name__ for o in out] == ["CallRecord", "Quarantined", "Quarantined", "CallRecord"]
    assert out[1].error_type == "malformed_json"


@pytest.mark.parametrize("line", ['"string"', "42", "null", "true"])
def test_non_object_json(line):
    [r] = ingest_all(line)
    assert isinstance(r, Quarantined) and r.error_type == "not_an_object"


def test_unknown_speaker_and_null_text():
    for tr in ([{"speaker": "robot", "text": "x"}], [{"speaker": "agent", "text": None}], 123, [None]):
        [r] = ingest_all(json.dumps(good(transcript=tr)))
        assert isinstance(r, Quarantined)


def test_speaker_aliases_and_text_transcript():
    [r] = ingest_all(json.dumps(good(transcript="Bot: hello there\nCaller: hi\n")))
    assert [t.speaker for t in r.transcript] == ["agent", "customer"]


def test_json_array_input():
    text = json.dumps([good(call_id="A"), good(call_id="B"), 5])
    out = ingest_all(text)
    assert [type(o).__name__ for o in out] == ["CallRecord", "CallRecord", "Quarantined"]


def test_broken_json_array_is_one_quarantine():
    out = ingest_all('[{"call_id": "A"}, ')
    assert len(out) == 1 and out[0].error_type == "malformed_json"


def test_bom_and_invalid_bytes_are_reported():
    text, replaced = decode_bytes(b"\xef\xbb\xbf" + json.dumps(good()).encode() + b"\n\xff\xfe")
    assert replaced >= 1 and text.startswith("{")


def test_unicode_text_accepted():
    [r] = ingest_all(json.dumps(good(transcript=[{"speaker": "agent", "text": "नमस्ते 日本語 😀 \u202e"}]), ensure_ascii=False))
    assert isinstance(r, CallRecord)


def test_oversize_record_rejected():
    big = good(transcript=[{"speaker": "agent", "text": "x" * 50}])
    lim = Limits(max_total_chars=10)
    [r] = [ingest_item(i, lim, "t") for i in iter_items(json.dumps(big))]
    assert isinstance(r, Quarantined) and r.error_type == "oversize"
    lim2 = Limits(max_turns=1)
    two = good(transcript=[{"speaker": "agent", "text": "a"}, {"speaker": "customer", "text": "b"}])
    [r2] = [ingest_item(i, lim2, "t") for i in iter_items(json.dumps(two))]
    assert r2.error_type == "oversize"


def test_deeply_nested_json_does_not_crash():
    nested = "[" * 5000 + "]" * 5000
    out = ingest_all('{"call_id":"A","transcript":' + nested + "}")
    assert len(out) == 1 and isinstance(out[0], Quarantined)


def test_labels_do_not_affect_hash_or_validity():
    a = CallRecord.model_validate(good(labels={"expected_policies": ["x"]}))
    b = CallRecord.model_validate(good(labels={}))
    assert a.canonical() == b.canonical()
