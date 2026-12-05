import io

import pandas as pd

from src.ingestion import iter_tabular_items


def test_csv_rows_normalize_and_invalid_json_is_accountable(pipe, store):
    csv_bytes = (
        'id,call_timestamp,conversation,agent\n'
        'CSV-1,2026-11-01T10:00:00Z,"Agent: Welcome\nCustomer: Hello",agent-1\n'
        'CSV-2,2026-11-01T11:00:00Z,"[{bad json]",agent-2\n'
    ).encode()
    items = list(iter_tabular_items(csv_bytes, "calls.csv"))

    assert len(items) == 2
    assert items[0].obj["call_id"] == "CSV-1"
    assert items[0].obj["agent_id"] == "agent-1"
    assert items[0].parse_error is None
    assert items[1].parse_error.startswith("transcript must contain valid JSON")

    result = pipe.run_items(iter(items), "calls.csv")
    assert result.processed == 1 and result.quarantined == 1
    assert result.accounted == 2
    assert store.query("SELECT call_id FROM calls")[0]["call_id"] == "CSV-1"
    assert store.query("SELECT error_type FROM errors WHERE stage='ingestion'")[0]["error_type"] == "malformed_json"


def test_xlsx_and_long_form_rows_normalize():
    frame = pd.DataFrame([
        {"conversation_id": "XLSX-1", "date": "2026-11-01T10:00:00Z", "role": "assistant", "utterance": "Hello"},
        {"conversation_id": "XLSX-1", "date": "2026-11-01T10:00:00Z", "role": "caller", "utterance": "Hi"},
    ])
    buffer = io.BytesIO()
    frame.to_excel(buffer, index=False)

    items = list(iter_tabular_items(buffer.getvalue(), "calls.xlsx"))

    assert len(items) == 1
    assert items[0].obj["call_id"] == "XLSX-1"
    assert items[0].obj["transcript"] == [
        {"speaker": "assistant", "text": "Hello"},
        {"speaker": "caller", "text": "Hi"},
    ]


def test_tabular_headers_and_format_errors_are_actionable():
    bad_headers = b"speaker,text\nagent,hello\n"
    try:
        list(iter_tabular_items(bad_headers, "calls.csv"))
    except ValueError as exc:
        assert "requires call_id and timestamp" in str(exc)
    else:
        raise AssertionError("missing required columns must be rejected")

    try:
        list(iter_tabular_items(b"data", "calls.tsv"))
    except ValueError as exc:
        assert "unsupported dataset format" in str(exc)
    else:
        raise AssertionError("unsupported file extensions must be rejected")

    empty_rows = b"call_id,timestamp,transcript\n"
    try:
        list(iter_tabular_items(empty_rows, "empty.csv"))
    except ValueError as exc:
        assert "no data rows" in str(exc)
    else:
        raise AssertionError("empty datasets must be rejected")


def test_tabular_record_size_limit_is_enforced():
    csv_bytes = ("call_id,timestamp,transcript\nBIG-1,2026-11-01T10:00:00Z,\"Agent: " + "x" * 100 + "\"\n").encode()

    item = next(iter_tabular_items(csv_bytes, "large.csv", max_record_chars=50))

    assert item.parse_error == "record exceeds 50 characters"
    assert item.obj is None
