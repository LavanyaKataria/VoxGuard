"""SQLite audit store.

Guarantees provided here (see docs/INVARIANTS.md for limits):
  * PRIMARY KEY(call_id) and UNIQUE(call_id, fingerprint) enforce idempotency in the DB itself.
  * Each call (row + violations + audit event) is written inside a SAVEPOINT within a batch
    transaction: a failure rolls back that call only, atomically.
  * If the batch COMMIT fails, *every* call in the batch is reported `failed`.
  * WAL + busy_timeout + BEGIN IMMEDIATE: concurrent writers serialize instead of corrupting.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any, Optional, Sequence

from ..models.results import Analyzed, Quarantined
from .base import AuditStore, SaveResult

SCHEMA = """
CREATE TABLE IF NOT EXISTS calls(
  call_id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL,
  call_timestamp TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status = 'processed'),
  source TEXT, run_id TEXT,
  content_hash TEXT NOT NULL,
  raw_json TEXT NOT NULL,
  turn_count INTEGER NOT NULL CHECK(turn_count > 0),
  violation_count INTEGER NOT NULL,
  risk_score REAL NOT NULL, risk_level TEXT NOT NULL,
  needs_review INTEGER NOT NULL CHECK(needs_review IN (0,1)),
  risk_breakdown TEXT NOT NULL,
  policy_version TEXT NOT NULL,
  latency_us INTEGER NOT NULL,
  processed_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS violations(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  call_id TEXT NOT NULL REFERENCES calls(call_id),
  fingerprint TEXT NOT NULL,
  policy_id TEXT NOT NULL, category TEXT NOT NULL, rule_id TEXT NOT NULL,
  severity TEXT NOT NULL CHECK(severity IN ('low','medium','high','critical')),
  turn_index INTEGER NOT NULL, speaker TEXT NOT NULL,
  evidence TEXT NOT NULL, evidence_redacted INTEGER NOT NULL DEFAULT 0,
  explanation TEXT NOT NULL,
  detected_at TEXT NOT NULL,
  needs_review INTEGER NOT NULL CHECK(needs_review IN (0,1)),
  policy_version TEXT NOT NULL,
  UNIQUE(call_id, fingerprint)
);
CREATE TABLE IF NOT EXISTS errors(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT, call_id TEXT, content_hash TEXT,
  stage TEXT NOT NULL, error_type TEXT NOT NULL, message TEXT NOT NULL,
  raw TEXT, line_no INTEGER, source TEXT,
  recoverable INTEGER NOT NULL DEFAULT 0,
  resolved INTEGER NOT NULL DEFAULT 0,
  recorded_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL, run_id TEXT, event TEXT NOT NULL, call_id TEXT, detail TEXT
);
CREATE TABLE IF NOT EXISTS runs(
  run_id TEXT PRIMARY KEY, source TEXT, policy_version TEXT,
  started_at TEXT NOT NULL, finished_at TEXT, status TEXT NOT NULL,
  summary_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_viol_call ON violations(call_id);
CREATE INDEX IF NOT EXISTS idx_viol_policy ON violations(policy_id, severity);
CREATE INDEX IF NOT EXISTS idx_calls_ts ON calls(call_timestamp);
CREATE INDEX IF NOT EXISTS idx_calls_review ON calls(needs_review, risk_score);
CREATE INDEX IF NOT EXISTS idx_errors_open ON errors(resolved, recoverable);
CREATE INDEX IF NOT EXISTS idx_audit_call ON audit_log(call_id);
"""


class StorageError(RuntimeError):
    """A write could not be completed; callers must NOT report success."""


class SQLiteAuditStore(AuditStore):
    def __init__(self, path: str | Path = ":memory:"):
        self.path = str(path)
        self._memory = self.path == ":memory:"
        self._local = threading.local()
        self._lock = threading.RLock()
        self._all_conns: list[sqlite3.Connection] = []
        if not self._memory:
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        conn = self._conn()
        with self._lock:
            conn.executescript(SCHEMA)

    # ----------------------------------------------------------------- connections
    def _conn(self) -> sqlite3.Connection:
        if self._memory:
            c = getattr(self, "_shared", None)
            if c is None:
                c = self._open(check_same_thread=False)
                self._shared = c
            return c
        c = getattr(self._local, "conn", None)
        if c is None:
            c = self._open(check_same_thread=True)
            self._local.conn = c
        return c

    def _open(self, check_same_thread: bool) -> sqlite3.Connection:
        c = sqlite3.connect(self.path, timeout=30, isolation_level=None, check_same_thread=check_same_thread)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys=ON")
        c.execute("PRAGMA busy_timeout=30000")
        if not self._memory:
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA synchronous=NORMAL")
        self._all_conns.append(c)
        return c

    def close(self) -> None:
        for c in self._all_conns:
            try:
                c.close()
            except sqlite3.Error:
                pass
        self._all_conns.clear()
        self._local = threading.local()
        if self._memory:
            self._shared = None  # type: ignore[assignment]

    def _commit(self, conn: sqlite3.Connection) -> None:
        """Isolated so tests can inject a commit failure."""
        conn.execute("COMMIT")

    # ---------------------------------------------------------------------- reads
    def existing_hashes(self, call_ids: Sequence[str]) -> dict[str, str]:
        out: dict[str, str] = {}
        ids = list(call_ids)
        conn = self._conn()
        for i in range(0, len(ids), 500):
            chunk = ids[i:i + 500]
            q = f"SELECT call_id, content_hash FROM calls WHERE call_id IN ({','.join('?' * len(chunk))})"
            with self._lock if self._memory else _NullCtx():
                for r in conn.execute(q, chunk):
                    out[r["call_id"]] = r["content_hash"]
        return out

    def query(self, sql: str, params: Sequence[Any] = ()) -> list[dict[str, Any]]:
        conn = self._conn()
        with self._lock if self._memory else _NullCtx():
            return [dict(r) for r in conn.execute(sql, params)]

    # --------------------------------------------------------------------- writes
    def save_batch(self, items: Sequence[Analyzed], run_id: str, now: str) -> list[SaveResult]:
        if not items:
            return []
        conn = self._conn()
        results: list[SaveResult] = []
        with self._lock if self._memory else _NullCtx():
            try:
                conn.execute("BEGIN IMMEDIATE")
            except sqlite3.Error as exc:
                return [SaveResult(a.call_id, "failed", f"cannot begin transaction: {exc}") for a in items]
            try:
                for a in items:
                    results.append(self._save_one(conn, a, run_id, now))
                self._commit(conn)
            except Exception as exc:  # commit (or unexpected) failure -> nothing may be reported as saved
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                return [SaveResult(a.call_id, "failed", f"batch commit failed: {exc}") for a in items]
        return results

    def _save_one(self, conn: sqlite3.Connection, a: Analyzed, run_id: str, now: str) -> SaveResult:
        conn.execute("SAVEPOINT sp")
        try:
            conn.execute(
                "INSERT INTO calls(call_id,agent_id,call_timestamp,status,source,run_id,content_hash,raw_json,turn_count,"
                "violation_count,risk_score,risk_level,needs_review,risk_breakdown,policy_version,latency_us,processed_at) "
                "VALUES(?,?,?,'processed',?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (a.call_id, a.agent_id, a.call_timestamp, a.source, run_id, a.content_hash, a.raw_json, a.turn_count,
                 len(a.violations), a.risk.score, a.risk.level, int(a.risk.needs_review),
                 json.dumps(a.risk.breakdown, sort_keys=True), a.policy_version, a.latency_us, now))
            review_sev = a.review_severities
            for v in a.violations:
                conn.execute(
                    "INSERT INTO violations(call_id,fingerprint,policy_id,category,rule_id,severity,turn_index,speaker,"
                    "evidence,evidence_redacted,explanation,detected_at,needs_review,policy_version) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (v.call_id, v.fingerprint, v.policy_id, v.category, v.rule_id, v.severity, v.turn_index, v.speaker,
                     v.evidence, int(v.evidence_redacted), v.explanation, v.detected_at or now,
                     int(v.severity in review_sev), a.policy_version))
            conn.execute("INSERT INTO audit_log(ts,run_id,event,call_id,detail) VALUES(?,?,?,?,?)",
                         (now, run_id, "call_processed", a.call_id,
                          f"violations={len(a.violations)} risk={a.risk.score} level={a.risk.level} policy={a.policy_version}"))
            conn.execute("RELEASE sp")
            return SaveResult(a.call_id, "processed")
        except sqlite3.IntegrityError as exc:
            conn.execute("ROLLBACK TO sp")
            conn.execute("RELEASE sp")
            row = conn.execute("SELECT content_hash FROM calls WHERE call_id=?", (a.call_id,)).fetchone()
            if row is not None:  # lost a race / reprocessing: idempotent, nothing written
                return SaveResult(a.call_id, "duplicate" if row["content_hash"] == a.content_hash else "conflict",
                                  "call already audited")
            return SaveResult(a.call_id, "failed", f"integrity error: {exc}")
        except sqlite3.Error as exc:
            conn.execute("ROLLBACK TO sp")
            conn.execute("RELEASE sp")
            return SaveResult(a.call_id, "failed", f"write failed: {exc}")

    def _exec_tx(self, fn) -> None:
        conn = self._conn()
        with self._lock if self._memory else _NullCtx():
            conn.execute("BEGIN IMMEDIATE")
            try:
                fn(conn)
                conn.execute("COMMIT")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise

    def record_quarantine(self, items: Sequence[Quarantined], run_id: str, now: str) -> None:
        if not items:
            return

        def work(conn: sqlite3.Connection) -> None:
            conn.executemany(
                "INSERT INTO errors(run_id,call_id,content_hash,stage,error_type,message,raw,line_no,source,recoverable,resolved,recorded_at) "
                "VALUES(?,?,?,'ingestion',?,?,?,?,?,0,0,?)",
                [(run_id, q.call_id, q.content_hash, q.error_type, q.message, q.raw_excerpt, q.line_no, q.source, now) for q in items])
            conn.executemany("INSERT INTO audit_log(ts,run_id,event,call_id,detail) VALUES(?,?,?,?,?)",
                             [(now, run_id, "record_quarantined", q.call_id, f"{q.error_type}: {q.message[:200]}") for q in items])
        try:
            self._exec_tx(work)
        except sqlite3.Error as exc:
            raise StorageError(f"could not record quarantined items: {exc}") from exc

    def record_error(self, *, run_id: str, call_id: Optional[str], content_hash: str, stage: str, error_type: str,
                     message: str, raw: str, recoverable: bool, now: str) -> bool:
        """Persist a processing failure. Returns False if even this write failed."""
        def work(conn: sqlite3.Connection) -> None:
            conn.execute(
                "INSERT INTO errors(run_id,call_id,content_hash,stage,error_type,message,raw,recoverable,resolved,recorded_at) "
                "VALUES(?,?,?,?,?,?,?,?,0,?)", (run_id, call_id, content_hash, stage, error_type, message[:1000], raw, int(recoverable), now))
            conn.execute("INSERT INTO audit_log(ts,run_id,event,call_id,detail) VALUES(?,?,?,?,?)",
                         (now, run_id, f"{stage}_error", call_id, f"{error_type}: {message[:200]}"))
        try:
            self._exec_tx(work)
            return True
        except sqlite3.Error:
            return False

    def resolve_error(self, error_id: int, now: str, note: str) -> None:
        def work(conn: sqlite3.Connection) -> None:
            conn.execute("UPDATE errors SET resolved=1 WHERE id=?", (error_id,))
            conn.execute("INSERT INTO audit_log(ts,event,call_id,detail) VALUES(?,?,?,?)", (now, "error_resolved", None, f"error_id={error_id} {note}"))
        self._exec_tx(work)

    def log_audit(self, event: str, call_id: Optional[str], detail: str, run_id: Optional[str], now: str) -> None:
        self._exec_tx(lambda c: c.execute("INSERT INTO audit_log(ts,run_id,event,call_id,detail) VALUES(?,?,?,?,?)",
                                          (now, run_id, event, call_id, detail)))

    def start_run(self, run_id: str, source: str, policy_version: str, now: str) -> None:
        self._exec_tx(lambda c: c.execute("INSERT INTO runs(run_id,source,policy_version,started_at,status) VALUES(?,?,?,?,'running')",
                                          (run_id, source, policy_version, now)))

    def finish_run(self, run_id: str, summary: dict[str, Any], now: str) -> None:
        ok = summary.get("accounted") == summary.get("input_count") and summary.get("unrecorded_failures", 0) == 0
        self._exec_tx(lambda c: c.execute("UPDATE runs SET finished_at=?, status=?, summary_json=? WHERE run_id=?",
                                          (now, "completed" if ok else "completed_with_issues", json.dumps(summary, sort_keys=True), run_id)))

    def fingerprint(self) -> tuple:
        r = self.query("SELECT (SELECT COUNT(*) FROM calls) c,(SELECT COUNT(*) FROM violations) v,"
                       "(SELECT COUNT(*) FROM errors) e,(SELECT COALESCE(MAX(id),0) FROM audit_log) a,"
                       "(SELECT COUNT(*) FROM errors WHERE resolved=1) r")[0]
        return (r["c"], r["v"], r["e"], r["a"], r["r"])


class _NullCtx:
    def __enter__(self): return self
    def __exit__(self, *a): return False
