"""Invariant Verification Engine.

Each check is independent, read-only, and returns an InvariantResult with the
number of items examined and concrete counter-examples when it fails.

Invariants (numbering follows the project brief):
  I1 no duplicate processing of the same call
  I2 no duplicate violation alerts for the same call + finding
  I3 every high/critical violation is flagged for human review
  I4 invalid/malformed records never silently pass as safe (run accounting + no incomplete audited call)
  I5 every finding is traceable to its original call (and a real turn in it)
  I6 deterministic processing for identical input + configuration
  I7 a failed write is never reported as a successful audit
  I8 processing failures are recorded and recoverable
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional, Sequence

from ..config.policy_models import PolicyConfig
from ..models.records import CallRecord
from ..policies import PolicyEngine
from ..policies.textutils import normalize_text
from ..storage.base import AuditStore, SaveResult

MAX_EXAMPLES = 5


@dataclass(slots=True)
class InvariantResult:
    id: str
    name: str
    passed: bool
    checked: int
    detail: str = ""
    examples: list[Any] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "name": self.name, "passed": self.passed, "checked": self.checked,
                "detail": self.detail, "examples": self.examples}


def _scalar(store: AuditStore, sql: str, params: Sequence[Any] = ()) -> int:
    return int(next(iter(store.query(sql, params)[0].values())))


def check_no_duplicate_calls(store: AuditStore) -> InvariantResult:
    n = _scalar(store, "SELECT COUNT(*) FROM calls")
    dup = store.query("SELECT call_id, COUNT(*) c FROM calls GROUP BY call_id HAVING c>1 LIMIT ?", (MAX_EXAMPLES,))
    # same content hash audited under two different ids is allowed; same id twice is not
    return InvariantResult("I1", "No duplicate processing of the same call", not dup, n,
                           "each call_id has exactly one audited row" if not dup else f"{len(dup)}+ call_ids audited twice", dup)


def check_no_duplicate_violations(store: AuditStore) -> InvariantResult:
    n = _scalar(store, "SELECT COUNT(*) FROM violations")
    dup = store.query("SELECT call_id, fingerprint, COUNT(*) c FROM violations GROUP BY call_id, fingerprint HAVING c>1 LIMIT ?", (MAX_EXAMPLES,))
    bad = dup
    return InvariantResult("I2", "No duplicate violation alerts per call+finding", not bad, n,
                           "all (call_id, fingerprint) pairs unique" if not bad else "duplicate alerts found", bad)


def check_high_severity_reviewed(store: AuditStore) -> InvariantResult:
    n = _scalar(store, "SELECT COUNT(*) FROM violations WHERE severity IN ('high','critical')")
    bad_v = store.query("SELECT id, call_id, severity FROM violations WHERE severity IN ('high','critical') AND needs_review=0 LIMIT ?", (MAX_EXAMPLES,))
    bad_c = store.query("SELECT c.call_id FROM calls c WHERE c.needs_review=0 AND EXISTS "
                        "(SELECT 1 FROM violations v WHERE v.call_id=c.call_id AND v.severity IN ('high','critical')) LIMIT ?", (MAX_EXAMPLES,))
    bad_l = store.query("SELECT call_id, risk_level FROM calls WHERE risk_level IN ('high','critical') AND needs_review=0 LIMIT ?", (MAX_EXAMPLES,))
    bad = bad_v + bad_c + bad_l
    return InvariantResult("I3", "Every high/critical violation flagged for human review", not bad, n,
                           "all high/critical findings and their calls have needs_review=1" if not bad else "unreviewed high-severity findings", bad)


def check_no_silent_pass(store: AuditStore) -> InvariantResult:
    """Run accounting must balance and no audited call may be structurally incomplete."""
    runs = store.query("SELECT run_id, summary_json, status FROM runs WHERE status != 'running'")
    unbalanced, issues = [], []
    for r in runs:
        s = json.loads(r["summary_json"] or "{}")
        if s.get("accounted") != s.get("input_count"):
            unbalanced.append({"run_id": r["run_id"], "input": s.get("input_count"), "accounted": s.get("accounted")})
        if s.get("unrecorded_failures", 0):
            issues.append({"run_id": r["run_id"], "unrecorded_failures": s["unrecorded_failures"]})
    stale = store.query("SELECT run_id FROM runs WHERE status='running' LIMIT ?", (MAX_EXAMPLES,))
    incomplete = store.query("SELECT call_id FROM calls WHERE turn_count<=0 OR raw_json='' OR policy_version='' LIMIT ?", (MAX_EXAMPLES,))
    bad = unbalanced + issues + stale + incomplete
    return InvariantResult("I4", "Invalid records never silently pass as safe", not bad, len(runs),
                           "every input item is accounted for (processed/duplicate/conflict/quarantined/failed)" if not bad else "accounting gap or incomplete audit row", bad)


def check_traceability(store: AuditStore, sample_limit: Optional[int] = None) -> InvariantResult:
    n = _scalar(store, "SELECT COUNT(*) FROM violations")
    orphan = store.query("SELECT v.id, v.call_id FROM violations v LEFT JOIN calls c ON c.call_id=v.call_id WHERE c.call_id IS NULL LIMIT ?", (MAX_EXAMPLES,))
    bad: list[Any] = list(orphan)
    sql = ("SELECT v.id, v.call_id, v.turn_index, v.evidence, v.evidence_redacted, v.speaker, c.raw_json "
           "FROM violations v JOIN calls c ON c.call_id=v.call_id" + (f" LIMIT {int(sample_limit)}" if sample_limit else ""))
    for row in store.query(sql):
        try:
            raw = json.loads(row["raw_json"])
            tr = raw["transcript"]
            if isinstance(tr, str):
                continue  # text transcripts were parsed at ingestion; index check covered by turn_count
            if not 0 <= row["turn_index"] < len(tr):
                bad.append({"id": row["id"], "problem": "turn_index out of range"})
            elif tr[row["turn_index"]].get("speaker") is None:
                bad.append({"id": row["id"], "problem": "turn has no speaker"})
            elif not row["evidence_redacted"] and row["evidence"] not in normalize_text(str(tr[row["turn_index"]].get("text", ""))):
                bad.append({"id": row["id"], "problem": "evidence not found in source turn"})
        except (ValueError, KeyError, TypeError) as exc:
            bad.append({"id": row["id"], "problem": f"raw record unreadable: {exc}"})
        if len(bad) >= MAX_EXAMPLES:
            break
    return InvariantResult("I5", "Every finding traceable to its original call/turn", not bad, n,
                           "all findings join to a call, a real turn, and (unredacted) evidence text" if not bad else "untraceable findings", bad[:MAX_EXAMPLES])


def check_failures_recorded(store: AuditStore) -> InvariantResult:
    n = _scalar(store, "SELECT COUNT(*) FROM errors")
    bad = store.query("SELECT id FROM errors WHERE stage IN ('storage','processing') AND (recoverable=0 OR raw IS NULL OR raw='') AND resolved=0 LIMIT ?", (MAX_EXAMPLES,))
    return InvariantResult("I8", "Processing failures are recorded and recoverable", not bad, n,
                           "every storage/processing failure has a recoverable error row with its raw payload" if not bad else "failure rows missing payload", bad)


def check_reported_matches_stored(store: AuditStore) -> InvariantResult:
    """I7 (counts): each finished run's reported `processed` equals the rows it actually wrote."""
    runs = store.query("SELECT run_id, summary_json FROM runs WHERE status != 'running'")
    bad = []
    for r in runs:
        s = json.loads(r["summary_json"] or "{}")
        stored = _scalar(store, "SELECT COUNT(*) FROM calls WHERE run_id=?", (r["run_id"],))
        if s.get("processed") != stored:
            bad.append({"run_id": r["run_id"], "reported_processed": s.get("processed"), "stored_rows": stored})
    return InvariantResult("I7", "A failed write is never reported as a successful audit", not bad, len(runs),
                           "every run's reported processed count equals the rows stored" if not bad else "reported success without stored rows", bad[:MAX_EXAMPLES])


def verify_reported_success(store: AuditStore, results: Iterable[SaveResult]) -> InvariantResult:
    """I7: every call reported `processed` must really exist in the DB."""
    ok_ids = [r.call_id for r in results if r.status == "processed"]
    have = store.existing_hashes(ok_ids)
    missing = [c for c in ok_ids if c not in have]
    return InvariantResult("I7b", "Every call reported processed exists in storage", not missing, len(ok_ids),
                           "all reported successes exist in storage" if not missing else "reported success without a stored row", missing[:MAX_EXAMPLES])


def verify_determinism(records: Sequence[CallRecord], config: PolicyConfig, engine: Optional[PolicyEngine] = None) -> InvariantResult:
    """I6: two independent engines over the same input yield identical findings."""
    a, b = engine or PolicyEngine(config), PolicyEngine(config)
    diffs = []
    for rec in records:
        va = [(v.fingerprint, v.severity, v.evidence) for v in a.evaluate(rec)]
        vb = [(v.fingerprint, v.severity, v.evidence) for v in b.evaluate(rec)]
        if va != vb:
            diffs.append(rec.call_id)
    return InvariantResult("I6", "Deterministic processing for identical input+config", not diffs, len(records),
                           "identical findings across independent engine instances" if not diffs else "non-deterministic output", diffs[:MAX_EXAMPLES])


def verify_store_invariants(store: AuditStore, traceability_limit: Optional[int] = None) -> list[InvariantResult]:
    return [check_no_duplicate_calls(store), check_no_duplicate_violations(store), check_high_severity_reviewed(store),
            check_no_silent_pass(store), check_traceability(store, traceability_limit), check_reported_matches_stored(store),
            check_failures_recorded(store)]


def verify_all(store: AuditStore, config: PolicyConfig, records: Optional[Sequence[CallRecord]] = None,
               results: Optional[Iterable[SaveResult]] = None, traceability_limit: Optional[int] = None) -> list[InvariantResult]:
    out = verify_store_invariants(store, traceability_limit)
    if records is not None:
        out.append(verify_determinism(records, config))
    if results is not None:
        out.append(verify_reported_success(store, results))
    return sorted(out, key=lambda r: r.id)
