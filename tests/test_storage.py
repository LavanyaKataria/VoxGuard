import json
import sqlite3
import threading

import pytest

from src.models.results import Analyzed, RiskResult, Violation
from src.processing import Pipeline
from src.storage import SQLiteAuditStore
from tests.conftest import FIXED_NOW, make_dict


def analyzed(cid, n_viol=1, h="h1"):
    vs = [Violation(cid, "VG-CLM-001", "c", "CLM-RISKFREE", "high", i, "agent", "e", "x", f"fp{cid}{i}", detected_at=FIXED_NOW) for i in range(n_viol)]
    return Analyzed(cid, "a", "2026-11-01T10:00:00Z", h, json.dumps({"transcript": [{"speaker": "agent", "text": "x"}]}), 1, vs,
                    RiskResult(35.0, "medium", True, {}), 10, "v1")


def test_roundtrip_and_counts(store):
    res = store.save_batch([analyzed("A", 2), analyzed("B", 0)], "r1", FIXED_NOW)
    assert [r.status for r in res] == ["processed", "processed"]
    assert store.query("SELECT COUNT(*) c FROM violations")[0]["c"] == 2
    assert store.query("SELECT COUNT(*) c FROM audit_log WHERE event='call_processed'")[0]["c"] == 2


def test_same_call_twice_is_idempotent(store):
    store.save_batch([analyzed("A")], "r1", FIXED_NOW)
    r = store.save_batch([analyzed("A")], "r2", FIXED_NOW)[0]
    assert r.status == "duplicate"
    assert store.query("SELECT COUNT(*) c FROM calls")[0]["c"] == 1
    assert store.query("SELECT COUNT(*) c FROM violations")[0]["c"] == 1


def test_same_id_different_content_is_conflict_and_original_kept(store):
    store.save_batch([analyzed("A", h="h1")], "r1", FIXED_NOW)
    assert store.save_batch([analyzed("A", h="h2")], "r2", FIXED_NOW)[0].status == "conflict"
    assert store.query("SELECT content_hash FROM calls")[0]["content_hash"] == "h1"


def test_unique_constraints_enforced_by_db_itself(store):
    store.save_batch([analyzed("A")], "r1", FIXED_NOW)
    conn = store._conn()
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("INSERT INTO violations(call_id,fingerprint,policy_id,category,rule_id,severity,turn_index,speaker,evidence,explanation,detected_at,needs_review,policy_version) "
                     "SELECT call_id,fingerprint,policy_id,category,rule_id,severity,turn_index,speaker,evidence,explanation,detected_at,needs_review,policy_version FROM violations")
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("INSERT INTO violations(call_id,fingerprint,policy_id,category,rule_id,severity,turn_index,speaker,evidence,explanation,detected_at,needs_review,policy_version) "
                     "VALUES('NOPE','f','p','c','r','high',0,'agent','e','x','t',1,'v')")  # FK violation
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("INSERT INTO calls(call_id,agent_id,call_timestamp,status,content_hash,raw_json,turn_count,violation_count,risk_score,risk_level,needs_review,risk_breakdown,policy_version,latency_us,processed_at) "
                     "VALUES('Z','a','t','failed','h','{}',1,0,0,'none',0,'{}','v',1,'t')")  # status must be 'processed'


def test_savepoint_atomicity_one_bad_call_does_not_poison_batch(store):
    store._conn().execute("CREATE TRIGGER boom BEFORE INSERT ON violations WHEN NEW.call_id='BAD' BEGIN SELECT RAISE(ABORT,'disk full'); END")
    res = store.save_batch([analyzed("OK1"), analyzed("BAD"), analyzed("OK2")], "r1", FIXED_NOW)
    assert [r.status for r in res] == ["processed", "failed", "processed"]
    assert {r["call_id"] for r in store.query("SELECT call_id FROM calls")} == {"OK1", "OK2"}  # no half-written BAD row
    assert store.query("SELECT COUNT(*) c FROM violations WHERE call_id='BAD'")[0]["c"] == 0


def test_commit_failure_reports_every_call_failed(tmp_path):
    class FailCommit(SQLiteAuditStore):
        def _commit(self, conn):
            raise sqlite3.OperationalError("simulated commit failure")
    s = FailCommit(tmp_path / "x.db")
    res = s.save_batch([analyzed("A"), analyzed("B")], "r1", FIXED_NOW)
    assert [r.status for r in res] == ["failed", "failed"]
    assert s.query("SELECT COUNT(*) c FROM calls")[0]["c"] == 0
    s.close()


def test_memory_store_works():
    s = SQLiteAuditStore(":memory:")
    assert s.save_batch([analyzed("A")], "r", FIXED_NOW)[0].status == "processed"
    assert s.fingerprint()[0] == 1


def test_concurrent_writers_same_calls_exactly_once(tmp_path):
    path = tmp_path / "c.db"
    SQLiteAuditStore(path).close()
    results, errors = [], []

    def worker():
        try:
            s = SQLiteAuditStore(path)
            for k in range(0, 40, 10):
                results.extend(s.save_batch([analyzed(f"C{i}", 2) for i in range(k, k + 10)], "rw", FIXED_NOW))
            s.close()
        except Exception as exc:  # pragma: no cover
            errors.append(exc)

    ts = [threading.Thread(target=worker) for _ in range(8)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert not errors
    s = SQLiteAuditStore(path)
    assert s.query("SELECT COUNT(*) c FROM calls")[0]["c"] == 40
    assert s.query("SELECT COUNT(*) c FROM violations")[0]["c"] == 80
    assert sum(r.status == "processed" for r in results) == 40
    assert sum(r.status == "duplicate" for r in results) == 40 * 7
    assert not [r for r in results if r.status == "failed"]


def test_concurrent_pipelines_no_duplicates(tmp_path, cfg):
    path = tmp_path / "p.db"
    SQLiteAuditStore(path).close()
    recs = [make_dict([("agent", "It is risk-free."), ("customer", "ok")], call_id=f"P{i}") for i in range(60)]
    summaries, errs = [], []

    def work():
        try:
            st = SQLiteAuditStore(path)
            summaries.append(Pipeline(st, cfg, batch_size=7).run_records(recs, "thr"))
            st.close()
        except Exception as e:  # pragma: no cover
            errs.append(e)

    ts = [threading.Thread(target=work) for _ in range(6)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert not errs
    st = SQLiteAuditStore(path)
    assert st.query("SELECT COUNT(*) c FROM calls")[0]["c"] == 60
    assert st.query("SELECT COUNT(*) c FROM violations")[0]["c"] == 60
    assert sum(s.processed for s in summaries) == 60
    assert all(s.accounted == s.input_count for s in summaries)
    assert sum(s.failed for s in summaries) == 0
