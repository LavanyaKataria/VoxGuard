"""Input data models (Pydantic) for voice-agent call records.

A call record is *untrusted input*. Everything here is strict about structure
(so malformed data is quarantined, never silently accepted) and lenient about
harmless variation (speaker aliases, timestamp formats, transcript as text).
"""
from __future__ import annotations

import math
import re
from datetime import datetime, timezone
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

AGENT_ALIASES = {"agent", "bot", "assistant", "ai", "voice_agent", "system_agent"}
CUSTOMER_ALIASES = {"customer", "user", "caller", "client", "human"}
_CALL_ID_RE = re.compile(r"^[A-Za-z0-9_.:\-]{1,128}$")
_LINE_PREFIX_RE = re.compile(r"^\s*([A-Za-z_ ]{2,20})\s*[:\-]\s*(.*)$")


def parse_timestamp(value: Any) -> datetime:
    """Normalize many timestamp shapes to a timezone-aware UTC datetime.

    Accepts ISO-8601 (with or without offset; naive values are assumed UTC),
    epoch seconds or milliseconds (int/float/numeric string). Rejects bools,
    NaN/inf, and years outside 2000-2100 (guards against garbage epochs).
    """
    if isinstance(value, bool) or value is None:
        raise ValueError("timestamp is missing or not a valid type")
    dt: datetime
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, (int, float)):
        dt = _from_epoch(float(value))
    elif isinstance(value, str):
        s = value.strip()
        if not s:
            raise ValueError("timestamp is empty")
        if re.fullmatch(r"-?\d+(\.\d+)?", s):
            dt = _from_epoch(float(s))
        else:
            try:
                dt = datetime.fromisoformat(s.replace("Z", "+00:00").replace("z", "+00:00"))
            except ValueError as exc:
                raise ValueError(f"unparseable timestamp {s[:40]!r}") from exc
    else:
        raise ValueError(f"unsupported timestamp type {type(value).__name__}")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    dt = dt.astimezone(timezone.utc)
    if not 2000 <= dt.year <= 2100:
        raise ValueError(f"timestamp year {dt.year} outside supported range 2000-2100")
    return dt


def _from_epoch(x: float) -> datetime:
    if not math.isfinite(x):
        raise ValueError("timestamp is not finite")
    if abs(x) > 1e11:  # milliseconds
        x /= 1000.0
    try:
        return datetime.fromtimestamp(x, tz=timezone.utc)
    except (OverflowError, OSError, ValueError) as exc:
        raise ValueError("epoch timestamp out of range") from exc


class Turn(BaseModel):
    model_config = ConfigDict(extra="ignore")
    speaker: str
    text: str
    timestamp: Optional[datetime] = None

    @field_validator("speaker", mode="before")
    @classmethod
    def _speaker(cls, v: Any) -> str:
        if not isinstance(v, str):
            raise ValueError("speaker must be a string")
        s = v.strip().lower()
        if s in AGENT_ALIASES:
            return "agent"
        if s in CUSTOMER_ALIASES:
            return "customer"
        raise ValueError(f"unknown speaker {v[:20]!r}")

    @field_validator("text", mode="before")
    @classmethod
    def _text(cls, v: Any) -> str:
        if not isinstance(v, str):
            raise ValueError("turn text must be a string")
        return v

    @field_validator("timestamp", mode="before")
    @classmethod
    def _ts(cls, v: Any) -> Optional[datetime]:
        return None if v is None else parse_timestamp(v)


class AgentEvent(BaseModel):
    """Structured event emitted by the voice-agent platform."""
    model_config = ConfigDict(extra="ignore")
    type: str = Field(min_length=1, max_length=64)
    timestamp: Optional[datetime] = None
    turn_index: Optional[int] = Field(default=None, ge=0)
    data: dict[str, Any] = Field(default_factory=dict)

    @field_validator("type", mode="before")
    @classmethod
    def _type(cls, v: Any) -> str:
        if not isinstance(v, str):
            raise ValueError("event type must be a string")
        return v.strip().lower()

    @field_validator("timestamp", mode="before")
    @classmethod
    def _ts(cls, v: Any) -> Optional[datetime]:
        return None if v is None else parse_timestamp(v)


class CallRecord(BaseModel):
    """A single voice-agent call: metadata + transcript + structured events."""
    model_config = ConfigDict(extra="ignore")
    call_id: str
    agent_id: str = "unknown-agent"
    timestamp: datetime
    session: dict[str, Any] = Field(default_factory=dict)
    transcript: list[Turn]
    events: list[AgentEvent] = Field(default_factory=list)
    labels: dict[str, Any] = Field(default_factory=dict)  # synthetic ground truth; NEVER read by detection

    @field_validator("call_id", mode="before")
    @classmethod
    def _call_id(cls, v: Any) -> str:
        if isinstance(v, bool) or v is None:
            raise ValueError("call_id is missing")
        if isinstance(v, int):
            v = str(v)
        if not isinstance(v, str):
            raise ValueError("call_id must be a string")
        v = v.strip()
        if not v:
            raise ValueError("call_id is empty")
        if not _CALL_ID_RE.match(v):
            raise ValueError("call_id must match [A-Za-z0-9_.:-]{1,128}")
        return v

    @field_validator("agent_id", mode="before")
    @classmethod
    def _agent_id(cls, v: Any) -> str:
        if v is None or (isinstance(v, str) and not v.strip()):
            return "unknown-agent"
        if isinstance(v, (str, int)) and not isinstance(v, bool):
            return str(v).strip()[:128]
        raise ValueError("agent_id must be a string")

    @field_validator("timestamp", mode="before")
    @classmethod
    def _ts(cls, v: Any) -> datetime:
        return parse_timestamp(v)

    @field_validator("transcript", mode="before")
    @classmethod
    def _transcript(cls, v: Any) -> Any:
        if isinstance(v, str):  # "Agent: hi\nCustomer: hello" style
            turns = []
            for line in v.splitlines():
                if not line.strip():
                    continue
                m = _LINE_PREFIX_RE.match(line)
                if not m:
                    raise ValueError("text transcript lines must look like 'Speaker: text'")
                turns.append({"speaker": m.group(1), "text": m.group(2)})
            return turns
        if not isinstance(v, list):
            raise ValueError("transcript must be a list of turns or a 'Speaker: text' string")
        return v

    @field_validator("session", "labels", mode="before")
    @classmethod
    def _dicts(cls, v: Any) -> Any:
        if v is None:
            return {}
        if not isinstance(v, dict):
            raise ValueError("must be an object")
        return v

    @field_validator("events", mode="before")
    @classmethod
    def _events(cls, v: Any) -> Any:
        return [] if v is None else v

    @model_validator(mode="after")
    def _non_empty_transcript(self) -> "CallRecord":
        if not any(t.text.strip() for t in self.transcript):
            raise ValueError("transcript is empty: a call with no content cannot be audited")
        return self

    def canonical(self) -> dict[str, Any]:
        """Normalized, label-free representation used for the content hash."""
        d = self.model_dump(mode="json")
        d.pop("labels", None)
        return d
