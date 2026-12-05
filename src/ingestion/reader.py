"""Call Data Ingestion Engine.

Parses JSON / JSONL text into items, validates each against the CallRecord
schema and either returns a CallRecord or a Quarantined item. Nothing is ever
dropped silently: every input line/element yields exactly one outcome.
"""
from __future__ import annotations

import hashlib
import io
import json
import re
from dataclasses import dataclass
from typing import Any, Iterator, Optional, Union

import pandas as pd
from pydantic import ValidationError

from ..config.policy_models import Limits
from ..models.records import CallRecord
from ..models.results import Quarantined

RAW_EXCERPT_CHARS = 20_000


@dataclass(slots=True)
class ParsedItem:
    line_no: int
    raw: str
    obj: Any = None
    parse_error: Optional[str] = None


TABULAR_ALIASES = {
    "call_id": {"callid", "call_id", "call_identifier", "id", "conversation_id", "session_id"},
    "timestamp": {"timestamp", "call_timestamp", "call_time", "started_at", "start_time", "datetime", "date"},
    "agent_id": {"agent_id", "agent_name", "agent", "bot_id"},
    "transcript": {"transcript", "transcript_text", "conversation", "conversation_text", "messages"},
    "speaker": {"speaker", "speaker_role", "role", "participant"},
    "text": {"text", "utterance", "utterance_text", "message", "content"},
    "turn_index": {"turn_index", "turn_number", "turn", "sequence", "sequence_number"},
    "events": {"events"},
}


def _column_key(value: Any) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(value).strip().lower()).strip("_")


def _cell_value(value: Any) -> Any:
    if value is None or (isinstance(value, float) and pd.isna(value)):
        return None
    if isinstance(value, pd.Timestamp):
        return value.isoformat()
    if hasattr(value, "item"):
        value = value.item()
    return value


def _decode_json_cell(value: Any, field: str) -> Any:
    value = _cell_value(value)
    if value is None or isinstance(value, (list, dict)):
        return value
    if not isinstance(value, str):
        raise ValueError(f"{field} must be JSON text or a supported structured value")
    try:
        return json.loads(value)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{field} must contain valid JSON: {exc.msg}") from exc


def iter_tabular_items(data: bytes, filename: str, max_record_chars: int = 2_000_000) -> Iterator[ParsedItem]:
    """Normalize CSV/XLS/XLSX rows into ordinary call records for the pipeline.

    Accepted layouts use call_id + timestamp + transcript (JSON turns or
    ``Speaker: text`` lines), or long-form call_id + timestamp + speaker + text.
    Invalid rows become ParsedItems with parse_error so the normal pipeline
    quarantines and accounts for them instead of silently discarding them.
    """
    suffix = filename.lower().rsplit(".", 1)[-1] if "." in filename else ""
    if suffix == "csv":
        frame = pd.read_csv(io.BytesIO(data), dtype=object, keep_default_na=False)
    elif suffix in {"xls", "xlsx"}:
        frame = pd.read_excel(io.BytesIO(data), dtype=object, keep_default_na=False,
                              engine="xlrd" if suffix == "xls" else "openpyxl")
    else:
        raise ValueError("unsupported dataset format; use CSV, XLS, or XLSX")
    if frame.empty:
        raise ValueError("dataset has no data rows")

    lookup = {_column_key(column): column for column in frame.columns}
    columns = {}
    for field, aliases in TABULAR_ALIASES.items():
        match = next((lookup[alias] for alias in sorted(aliases) if alias in lookup), None)
        if match is not None:
            columns[field] = match
    if "call_id" not in columns or "timestamp" not in columns:
        raise ValueError("dataset requires call_id and timestamp columns (aliases: id, conversation_id, call_timestamp, date)")
    if "transcript" not in columns and not {"speaker", "text"} <= columns.keys():
        raise ValueError("dataset requires a transcript column or both speaker and text columns")

    rows: list[tuple[int, dict[str, Any]]] = []
    row_errors: list[ParsedItem] = []
    if "transcript" in columns:
        for row_no, (_, series) in enumerate(frame.iterrows(), start=2):
            raw = {field: _cell_value(series[column]) for field, column in columns.items()}
            if not any(value not in (None, "") for value in raw.values()):
                continue
            record = {key: raw[key] for key in ("call_id", "timestamp", "agent_id") if raw.get(key) not in (None, "")}
            transcript = raw.get("transcript")
            try:
                if isinstance(transcript, str) and transcript.lstrip().startswith("["):
                    transcript = _decode_json_cell(transcript, "transcript")
                record["transcript"] = transcript
                events = raw.get("events")
                if events not in (None, ""):
                    record["events"] = _decode_json_cell(events, "events")
            except ValueError as exc:
                raw_row = json.dumps(raw, ensure_ascii=False, default=str)
                row_errors.append(ParsedItem(row_no, raw_row[:RAW_EXCERPT_CHARS], parse_error=str(exc)))
                continue
            rows.append((row_no, record))
    else:
        grouped: dict[tuple[str, str], tuple[int, dict[str, Any]]] = {}
        for row_no, (_, series) in enumerate(frame.iterrows(), start=2):
            raw = {field: _cell_value(series[column]) for field, column in columns.items()}
            if not any(value not in (None, "") for value in raw.values()):
                continue
            key = (str(raw.get("call_id", "")), str(raw.get("timestamp", "")))
            if not all(raw.get(name) not in (None, "") for name in ("call_id", "timestamp")):
                key = (f"__invalid_row_{row_no}", "")
            if key not in grouped:
                record = {name: raw[name] for name in ("call_id", "timestamp", "agent_id") if raw.get(name) not in (None, "")}
                record["transcript"] = []
                grouped[key] = (row_no, record)
            turn = {"speaker": raw.get("speaker"), "text": raw.get("text")}
            if raw.get("turn_index") not in (None, ""):
                try:
                    turn["_turn_index"] = int(raw["turn_index"])
                except (TypeError, ValueError):
                    turn["_turn_index"] = len(grouped[key][1]["transcript"])
            grouped[key][1]["transcript"].append(turn)
        for first_row, record in grouped.values():
            turns = record["transcript"]
            turns.sort(key=lambda turn: turn.pop("_turn_index", 0))
            rows.append((first_row, record))

    for row_no, record in rows:
        raw = json.dumps(record, ensure_ascii=False, default=str)
        if len(raw) > max_record_chars:
            row_errors.append(ParsedItem(row_no, raw[:RAW_EXCERPT_CHARS],
                                         parse_error=f"record exceeds {max_record_chars} characters"))
        else:
            row_errors.append(ParsedItem(row_no, raw, obj=record))
    yield from sorted(row_errors, key=lambda item: item.line_no)

def decode_bytes(data: bytes) -> tuple[str, int]:
    """Decode uploaded bytes (UTF-8, BOM tolerated). Returns (text, replaced_chars)."""
    text = data.decode("utf-8-sig", errors="replace")
    return text, text.count("\ufffd")


def iter_items(text: str, max_record_chars: int = 2_000_000) -> Iterator[ParsedItem]:
    """Yield one ParsedItem per JSONL line, or per element of a top-level JSON array."""
    stripped = text.lstrip()
    if stripped.startswith("["):
        try:
            arr = json.loads(text)
        except (json.JSONDecodeError, RecursionError) as exc:
            yield ParsedItem(1, text[:RAW_EXCERPT_CHARS], parse_error=f"malformed JSON array: {exc}")
            return
        for n, el in enumerate(arr, 1):
            yield ParsedItem(n, json.dumps(el, ensure_ascii=False) if not isinstance(el, str) else el, obj=el)
        return
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        if len(line) > max_record_chars:
            yield ParsedItem(n, line[:RAW_EXCERPT_CHARS], parse_error=f"record exceeds {max_record_chars} characters")
            continue
        try:
            yield ParsedItem(n, line, obj=json.loads(line))
        except (json.JSONDecodeError, RecursionError) as exc:
            yield ParsedItem(n, line, parse_error=f"malformed JSON: {exc}")


def _hash(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()


def _best_effort_id(obj: Any) -> Optional[str]:
    if isinstance(obj, dict):
        cid = obj.get("call_id")
        if isinstance(cid, (str, int)) and not isinstance(cid, bool) and str(cid).strip():
            return str(cid).strip()[:128]
    return None


def ingest_item(item: ParsedItem, limits: Limits, source: str = "") -> Union[CallRecord, Quarantined]:
    def quarantine(kind: str, msg: str) -> Quarantined:
        return Quarantined(item.line_no, source, kind, msg[:500], _best_effort_id(item.obj),
                           _hash(item.raw), item.raw[:RAW_EXCERPT_CHARS])

    if item.parse_error:
        return quarantine("malformed_json", item.parse_error)
    if not isinstance(item.obj, dict):
        return quarantine("not_an_object", f"expected a JSON object, got {type(item.obj).__name__}")
    try:
        rec = CallRecord.model_validate(item.obj)
    except ValidationError as exc:
        errs = exc.errors()
        first = errs[0]
        loc = ".".join(str(x) for x in first["loc"])
        msg = f"{loc}: {first['msg']}"
        top = first["loc"][0] if first["loc"] else ""
        if "transcript is empty" in first["msg"]:
            kind = "empty_transcript"
        elif top == "call_id":
            low = first["msg"].lower()
            kind = "missing_call_id" if first["type"] == "missing" or "missing" in low or "empty" in low else "invalid_call_id"
        elif top == "timestamp":
            kind = "invalid_timestamp"
        elif top == "transcript":
            kind = "empty_transcript" if "empty" in first["msg"].lower() else "invalid_transcript"
        else:
            kind = "schema_validation"
        if len(errs) > 1:
            msg += f" (+{len(errs) - 1} more errors)"
        return quarantine(kind, msg)
    except (RecursionError, ValueError) as exc:  # pathological nesting etc.
        return quarantine("schema_validation", str(exc))
    if len(rec.transcript) > limits.max_turns:
        return quarantine("oversize", f"{len(rec.transcript)} turns exceeds limit {limits.max_turns}")
    total = sum(len(t.text) for t in rec.transcript)
    if total > limits.max_total_chars:
        return quarantine("oversize", f"{total} transcript chars exceeds limit {limits.max_total_chars}")
    return rec
