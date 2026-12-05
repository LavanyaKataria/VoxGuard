"""Processing orchestration: ingest -> detect -> score -> persist -> account.

Flow per run:
  1. start_run (audit trail)
  2. for each input item: validate (quarantine on failure) -> analyze (pure) -> batch
  3. each batch: dedupe against DB + run -> save_batch (one transaction, savepoint per call)
  4. failures are recorded in `errors` (recoverable) and NEVER counted as processed
  5. finish_run with a conservation check: processed+duplicates+conflicts+quarantined+failed == input

`analyze()` is a pure function of (record, config): same input -> same output
(except the `detected_at` stamp, which comes from the injected clock).
"""
from __future__ import annotations

import hashlib
import json
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable, Iterator, Optional, Union

from ..config.policy_models import PolicyConfig, load_policy_config
from ..ingestion import ParsedItem, decode_bytes, ingest_item, iter_items
from ..models.records import CallRecord
from ..models.results import Analyzed, Quarantined, RunSummary
from ..policies import PolicyEngine
from ..risk import RiskScorer
from ..storage.base import AuditStore


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def content_hash(rec: CallRecord) -> str:
    blob = json.dumps(rec.canonical(), sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8", "replace")).hexdigest()


class Pipeline:
    def __init__(self, store: AuditStore, config: Optional[PolicyConfig] = None,
                 clock: Callable[[], str] = utc_now_iso, batch_size: int = 500):
        self.store = store
        self.config = config or load_policy_config()
        self.engine = PolicyEngine(self.config)
        self.scorer = RiskScorer(self.config)
        self.clock = clock
        self.batch_size = max(1, batch_size)

    # ------------------------------------------------------------------ pure core
    def analyze(self, rec: CallRecord, raw_json: str = "", source: str = "", line_no: int = 0,
                started_ns: Optional[int] = None) -> Analyzed:
        t0 = started_ns if started_ns is not None else time.perf_counter_ns()
        violations = self.engine.evaluate(rec)
        now = self.clock()
        stamped = [type(v)(**{**v.to_dict(), "detected_at": now}) for v in violations]
        risk = self.scorer.score(stamped)
        latency_us = (time.perf_counter_ns() - t0) // 1000
        return Analyzed(
            call_id=rec.call_id, agent_id=rec.agent_id,
            call_timestamp=rec.timestamp.strftime("%Y-%m-%dT%H:%M:%SZ"),
            content_hash=content_hash(rec),
            raw_json=raw_json or json.dumps(rec.canonical(), ensure_ascii=False),
            turn_count=len(rec.transcript), violations=stamped, risk=risk, latency_us=int(latency_us),
            policy_version=self.config.policy_version, source=source, line_no=line_no,
            review_severities=tuple(self.config.risk.review_severities),
        )

    def analyze_item(self, item: ParsedItem, source: str = "") -> Union[Analyzed, Quarantined]:
        t0 = time.perf_counter_ns()
        out = ingest_item(item, self.config.limits, source)
        if isinstance(out, Quarantined):
            return out
        return self.analyze(out, raw_json=item.raw, source=source, line_no=item.line_no, started_ns=t0)

    # ------------------------------------------------------------------ run drivers
    def run_text(self, text: str, source: str = "text") -> RunSummary:
        return self.run_items(iter_items(text, self.config.limits.max_record_chars), source)

    def run_bytes(self, data: bytes, source: str = "upload") -> RunSummary:
        text, replaced = decode_bytes(data)
        summary = self.run_text(text, source)
        if replaced:
            summary.notes.append(f"{replaced} undecodable byte(s) replaced with U+FFFD")
            self.store.log_audit("decode_warning", None, f"{replaced} undecodable bytes in {source}", summary.run_id, self.clock())
        return summary

    def run_file(self, path: Union[str, Path]) -> RunSummary:
        p = Path(path)
        return self.run_bytes(p.read_bytes(), p.name)

    def run_records(self, records: Iterable[dict], source: str = "records") -> RunSummary:
        """Convenience for dict inputs (tests, API use)."""
        return self.run_items((ParsedItem(n, json.dumps(r, ensure_ascii=False), obj=r) for n, r in enumerate(records, 1)), source)

    def run_items(self, items: Iterator[ParsedItem], source: str) -> RunSummary:
        run_id = f"run-{uuid.uuid4().hex[:12]}"
        s = RunSummary(run_id=run_id, source=source, policy_version=self.config.policy_version)
        wall0 = time.perf_counter()
        self.store.start_run(run_id, source, s.policy_version, self.clock())
        seen: dict[str, str] = {}
        pending: list[Analyzed] = []
        quarantine: list[Quarantined] = []
        for item in items:
            s.input_count += 1
            t = time.perf_counter()
            out = self.analyze_item(item, source)
            s.analysis_seconds += time.perf_counter() - t
            if isinstance(out, Quarantined):
                s.quarantined += 1
                quarantine.append(out)
                if len(quarantine) >= self.batch_size:
                    self._flush_quarantine(quarantine, s)
                continue
            prev = seen.get(out.call_id)
            if prev is not None:  # duplicate inside this run
                if prev == out.content_hash:
                    s.duplicates += 1
                    self.store.log_audit("duplicate_skipped", out.call_id, "identical call repeated in run", run_id, self.clock())
                else:
                    s.conflicts += 1
                    self._record_conflict(out, run_id)
                continue
            seen[out.call_id] = out.content_hash
            pending.append(out)
            if len(pending) >= self.batch_size:
                self._flush(pending, s)
        self._flush(pending, s)
        self._flush_quarantine(quarantine, s)
        s.wall_seconds = time.perf_counter() - wall0
        self.store.finish_run(run_id, s.to_dict(), self.clock())
        return s

    # ------------------------------------------------------------------- internals
    def _flush_quarantine(self, quarantine: list[Quarantined], s: RunSummary) -> None:
        if not quarantine:
            return
        t = time.perf_counter()
        try:
            self.store.record_quarantine(quarantine, s.run_id, self.clock())
        except Exception as exc:  # never lose track: surface as an unrecorded failure
            s.unrecorded_failures += len(quarantine)
            s.notes.append(f"quarantine write failed: {exc}")
        s.db_seconds += time.perf_counter() - t
        quarantine.clear()

    def _record_conflict(self, a: Analyzed, run_id: str) -> None:
        self.store.record_error(run_id=run_id, call_id=a.call_id, content_hash=a.content_hash, stage="dedupe",
                               error_type="conflicting_duplicate",
                               message="same call_id with different content; original kept, new version NOT audited",
                               raw=a.raw_json[:20000], recoverable=False, now=self.clock())

    def _flush(self, pending: list[Analyzed], s: RunSummary) -> None:
        if not pending:
            return
        t = time.perf_counter()
        batch = list(pending)
        pending.clear()
        existing = self.store.existing_hashes([a.call_id for a in batch])
        to_save: list[Analyzed] = []
        for a in batch:
            h = existing.get(a.call_id)
            if h is None:
                to_save.append(a)
            elif h == a.content_hash:
                s.duplicates += 1
                self.store.log_audit("duplicate_skipped", a.call_id, "already audited", s.run_id, self.clock())
            else:
                s.conflicts += 1
                self._record_conflict(a, s.run_id)
        by_id = {a.call_id: a for a in to_save}
        for r in self.store.save_batch(to_save, s.run_id, self.clock()):
            a = by_id[r.call_id]
            if r.status == "processed":
                s.processed += 1
                s.flagged += 1 if a.violations else 0
            elif r.status == "duplicate":
                s.duplicates += 1
            elif r.status == "conflict":
                s.conflicts += 1
                self._record_conflict(a, s.run_id)
            else:
                s.failed += 1
                ok = self.store.record_error(run_id=s.run_id, call_id=a.call_id, content_hash=a.content_hash, stage="storage",
                                             error_type="write_failed", message=r.message, raw=a.raw_json, recoverable=True, now=self.clock())
                if not ok:
                    s.unrecorded_failures += 1
        s.db_seconds += time.perf_counter() - t

    # --------------------------------------------------------------------- recovery
    def retry_failed(self) -> RunSummary:
        """Re-process unresolved, recoverable failures from the errors table."""
        rows = self.store.query("SELECT id, raw FROM errors WHERE recoverable=1 AND resolved=0 ORDER BY id")
        run_id = f"retry-{uuid.uuid4().hex[:10]}"
        s = RunSummary(run_id=run_id, source="retry", policy_version=self.config.policy_version)
        self.store.start_run(run_id, "retry", s.policy_version, self.clock())
        for row in rows:
            s.input_count += 1
            item = next(iter_items(row["raw"] or "", self.config.limits.max_record_chars), None)
            out = self.analyze_item(item, "retry") if item else None
            if isinstance(out, Analyzed):
                res = self.store.save_batch([out], run_id, self.clock())[0]
                if res.status in ("processed", "duplicate"):
                    s.processed += res.status == "processed"
                    s.duplicates += res.status == "duplicate"
                    self.store.resolve_error(row["id"], self.clock(), f"retried -> {res.status}")  # type: ignore[attr-defined]
                    continue
                if res.status == "conflict":
                    s.conflicts += 1
                    continue
            s.failed += 1
        self.store.finish_run(run_id, s.to_dict(), self.clock())
        return s
