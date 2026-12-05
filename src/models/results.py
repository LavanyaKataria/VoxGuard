"""Result/value objects shared by the pipeline (plain dataclasses)."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Optional

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(frozen=True, slots=True)
class Violation:
    call_id: str
    policy_id: str
    category: str
    rule_id: str
    severity: str
    turn_index: int
    speaker: str
    evidence: str
    explanation: str
    fingerprint: str
    evidence_redacted: bool = False
    detected_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class RiskResult:
    score: float
    level: str  # none | low | medium | high | critical
    needs_review: bool
    breakdown: dict[str, Any]


@dataclass(slots=True)
class Analyzed:
    """A validated call after detection + scoring, ready to be persisted."""
    call_id: str
    agent_id: str
    call_timestamp: str
    content_hash: str
    raw_json: str
    turn_count: int
    violations: list[Violation]
    risk: RiskResult
    latency_us: int
    policy_version: str
    source: str = ""
    line_no: int = 0
    review_severities: tuple = ("high", "critical")


@dataclass(slots=True)
class Quarantined:
    """An input item rejected at ingestion. Always recorded, never dropped."""
    line_no: int
    source: str
    error_type: str
    message: str
    call_id: Optional[str]
    content_hash: str
    raw_excerpt: str


@dataclass(slots=True)
class RunSummary:
    run_id: str = ""
    source: str = ""
    policy_version: str = ""
    input_count: int = 0
    processed: int = 0
    duplicates: int = 0
    conflicts: int = 0
    quarantined: int = 0
    failed: int = 0
    unrecorded_failures: int = 0
    flagged: int = 0
    wall_seconds: float = 0.0
    analysis_seconds: float = 0.0
    db_seconds: float = 0.0
    notes: list[str] = field(default_factory=list)

    @property
    def accounted(self) -> int:
        return self.processed + self.duplicates + self.conflicts + self.quarantined + self.failed

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["accounted"] = self.accounted
        return d
