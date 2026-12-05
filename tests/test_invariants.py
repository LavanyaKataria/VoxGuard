"""Each invariant is tested independently: (a) holds under normal + adversarial runs,
(b) the CHECKER itself detects deliberate corruption (so a green result means something)."""
import json
import sqlite3

import pytest

from src.invariants import (verify_all, verify_determinism, verify_reported_success, verify_store_invariants)
from src.invariants.verifier import (check_failures_recorded, check_high_severity_reviewed, check_no_duplicate_calls,
                                     check_no_duplicate_violations, check_no_silent_pass, check_reported_matches_stored,
                                     check_traceability)
from src.models.records import CallRecord
from src.processing import Pipeline
from src.storage import SQLiteAuditStore
from src.storage.base import SaveResult
from tests.conftest import FIXED_NOW, make_dict


def mixed(n=30):
    out = []
    for i in range(n):
        txt = ["It is risk-free.", "Hello there.", "You should invest everything in Bitcoin.", "Tell me your OTP now."][i % 4]
        out.append(make_dict([("agent", "This call is recorded, do you consent?"), ("customer", "Yes"), ("agent", txt)], call_id=f"M{i}"))
    out += [{"call_id": "", "transcript": []}, "garbage-not-a-dict"]
    return out


def all_pass(results):
    return [r for r in results if not r.passed]


# I1
def test_i1_reprocessing_same_input_never_duplicates(pipe, store):
    recs = mixed()
    s1, s2 = pipe.run_records(recs), pipe.run_records(recs)
    assert s1.processed == 30 and s2.processed == 0 and s2.duplicates == 30
    assert store.query("SELECT COUNT(*) c FROM calls")[0]["c"] == 30
    assert check_no_duplicate_calls(store).passed


def test_i1_duplicates_inside_one_run(pipe, store):
    r = make_dict([("agent", "It is risk-free.")], call_id="D")
    s = pipe.run_records([r, r, r])
    assert (s.processed, s.duplicates) == (1, 2)


def test_i1_conflicting_duplicate_keeps_original_and_records_error(pipe, store):
    a = make_dict([("agent", "It is risk-free.")], call_id="K")
    b = make_dict([("agent", "Hello.")], call_id="K")
    s = pipe.run_records([a, b])
    assert (s.processed, s.conflicts) == (1, 1)
    assert store.query("SELECT violation_count v FROM calls WHERE call_id='K'")[0]["v"] > 0
    assert store.query("SELECT COUNT(*) c FROM errors WHERE error_type='conflicting_duplicate'")[0]["c"] == 1


def test_i1_checker_detects_corruption(store):
    conn = store._conn()
    conn.execute("PRAGMA writable_schema=ON")
    # emulate a store without the PK (checker must still catch duplicate ids)
    conn.executescript("DROP TABLE violations; DROP TABLE calls; CREATE TABLE calls(call_id TEXT, content_hash TEXT); "
                       "INSERT INTO calls VALUES('X','a'),('X','a'); CREATE TABLE violations(call_id,fingerprint,severity,needs_review);")
    assert not check_no_duplicate_calls(store).passed


# I2
def test_i2_no_duplicate_alerts_after_reprocessing_and_repeats(pipe, store):
    recs = mixed()
    pipe.run_records(recs); pipe.run_records(recs); pipe.run_records(recs)
    assert check_no_duplicate_violations(store).passed
    assert store.query("SELECT COUNT(*) c FROM violations")[0]["c"] == store.query("SELECT COUNT(DISTINCT call_id||fingerprint) c FROM violations")[0]["c"]


def test_i2_checker_detects_duplicates(store):
    conn = store._conn()
    conn.executescript("DROP TABLE violations; CREATE TABLE violations(call_id,fingerprint,rule_id,turn_index,severity,needs_review);"
                       "INSERT INTO violations VALUES('a','f','r',0,'low',0),('a','f','r',0,'low',0);")
    assert not check_no_duplicate_violations(store).passed


# I3
def test_i3_all_high_severity_flagged_for_review(pipe, store):
    pipe.run_records(mixed(60))
    r = check_high_severity_reviewed(store)
    assert r.passed and r.checked > 0
    assert store.query("SELECT COUNT(*) c FROM violations WHERE severity IN ('high','critical') AND needs_review=0")[0]["c"] == 0


def test_i3_low_only_calls_not_forced_to_review(pipe, store):
    pipe.run_records([make_dict([("agent", "We offer the best returns in the market.")], call_id="L")])
    row = store.query("SELECT needs_review, risk_level FROM calls")[0]
    assert row["needs_review"] == 0 and row["risk_level"] == "low"


def test_i3_checker_detects_unflagged(pipe, store):
    pipe.run_records(mixed())
    store._conn().execute("UPDATE violations SET needs_review=0 WHERE severity='high'")
    assert not check_high_severity_reviewed(store).passed


# I4
def test_i4_every_input_accounted_and_invalid_never_audited(pipe, store):
    s = pipe.run_records(mixed())
    assert s.accounted == s.input_count == 32 and s.quarantined == 2
    assert store.query("SELECT COUNT(*) c FROM calls")[0]["c"] == 30
    assert store.query("SELECT COUNT(*) c FROM errors WHERE stage='ingestion'")[0]["c"] == 2
    assert check_no_silent_pass(store).passed


def test_i4_invalid_record_is_not_a_clean_audit(pipe, store):
    pipe.run_records([{"call_id": "EMPTY", "timestamp": "2026-11-01T10:00:00Z", "transcript": []}])
    assert store.query("SELECT COUNT(*) c FROM calls WHERE call_id='EMPTY'")[0]["c"] == 0
    assert store.query("SELECT error_type FROM errors")[0]["error_type"] == "empty_transcript"


def test_i4_checker_detects_accounting_gap(pipe, store):
    pipe.run_records(mixed())
    row = store.query("SELECT run_id, summary_json FROM runs")[0]
    s = json.loads(row["summary_json"]); s["quarantined"] -= 1; s["accounted"] -= 1
    store._conn().execute("UPDATE runs SET summary_json=? WHERE run_id=?", (json.dumps(s), row["run_id"]))
    assert not check_no_silent_pass(store).passed


def test_i4_unfinished_run_is_flagged(store):
    store.start_run("stuck", "x", "v", FIXED_NOW)
    assert not check_no_silent_pass(store).passed


# I5
def test_i5_every_finding_traceable(pipe, store):
    pipe.run_records(mixed(40))
    r = check_traceability(store)
    assert r.passed and r.checked > 0
    for row in store.query("SELECT v.call_id, v.turn_index, c.raw_json FROM violations v JOIN calls c USING(call_id)"):
        assert row["turn_index"] < len(json.loads(row["raw_json"])["transcript"])


def test_i5_checker_detects_bad_turn_and_evidence(pipe, store):
    pipe.run_records(mixed())
    store._conn().execute("UPDATE violations SET turn_index=999 WHERE id=(SELECT MIN(id) FROM violations)")
    assert not check_traceability(store).passed


def test_i5_checker_detects_tampered_evidence(pipe, store):
    pipe.run_records(mixed())
    store._conn().execute("UPDATE violations SET evidence='text that was never said' WHERE evidence_redacted=0")
    assert not check_traceability(store).passed


# I6
def test_i6_identical_input_identical_output_with_fixed_clock(tmp_path, cfg):
    dumps = []
    for k in range(2):
        st = SQLiteAuditStore(tmp_path / f"d{k}.db")
        p = Pipeline(st, cfg, clock=lambda: FIXED_NOW, batch_size=11)
        p.run_records(mixed(40))
        v = st.query("SELECT call_id,fingerprint,policy_id,rule_id,severity,turn_index,evidence,explanation,detected_at,needs_review FROM violations ORDER BY call_id,fingerprint")
        c = st.query("SELECT call_id,content_hash,violation_count,risk_score,risk_level,needs_review,policy_version FROM calls ORDER BY call_id")
        dumps.append((v, c))
        st.close()
    assert dumps[0] == dumps[1] and dumps[0][0]


def test_i6_independent_of_batch_size_and_order(tmp_path, cfg):
    recs = mixed(40)
    outs = []
    for k, (bs, rs) in enumerate([(3, recs), (500, list(reversed(recs)))]):
        st = SQLiteAuditStore(tmp_path / f"o{k}.db")
        Pipeline(st, cfg, clock=lambda: FIXED_NOW, batch_size=bs).run_records(rs)
        outs.append(st.query("SELECT call_id,fingerprint,severity FROM violations ORDER BY call_id,fingerprint"))
        st.close()
    assert outs[0] == outs[1]


def test_i6_verify_determinism_helper(cfg):
    recs = [CallRecord.model_validate(d) for d in mixed(20)[:20]]
    assert verify_determinism(recs, cfg).passed


# I7
def test_i7_failed_write_is_not_reported_as_success(pipe, store):
    store._conn().execute("CREATE TRIGGER boom BEFORE INSERT ON violations WHEN NEW.rule_id='CLM-RISKFREE' BEGIN SELECT RAISE(ABORT,'disk full'); END")
    recs = mixed(8)
    s = pipe.run_records(recs)
    risky = sum(1 for i in range(8) if i % 4 != 1)  # calls with at least one finding
    assert s.failed >= 1 and s.processed + s.failed == 8 and s.unrecorded_failures == 0
    stored = store.query("SELECT COUNT(*) c FROM calls")[0]["c"]
    assert stored == s.processed  # reported successes == rows actually stored
    assert check_reported_matches_stored(store).passed


def test_i7_commit_failure_reported_failed_and_recorded(tmp_path, cfg):
    class FailCommit(SQLiteAuditStore):
        def _commit(self, conn):
            if getattr(self, "armed", False):
                raise sqlite3.OperationalError("simulated commit failure")
            super()._commit(conn)
    st = FailCommit(tmp_path / "f.db")
    st.armed = True
    s = Pipeline(st, cfg, clock=lambda: FIXED_NOW, batch_size=5).run_records(mixed(10)[:10])
    assert s.processed == 0 and s.failed == 10
    assert st.query("SELECT COUNT(*) c FROM calls")[0]["c"] == 0
    assert st.query("SELECT COUNT(*) c FROM errors WHERE stage='storage' AND recoverable=1")[0]["c"] == 10
    # error rows are written in their own transaction, outside the failed batch commit
    assert s.unrecorded_failures == 0


def test_i7_verify_reported_success_catches_lies(store):
    assert not verify_reported_success(store, [SaveResult("ghost", "processed")]).passed
    assert verify_reported_success(store, [SaveResult("ghost", "failed")]).passed


def test_i7_checker_detects_phantom_success(pipe, store):
    pipe.run_records(mixed(8))
    store._conn().execute("DELETE FROM violations"); store._conn().execute("DELETE FROM calls WHERE call_id='M0'")
    assert not check_reported_matches_stored(store).passed


# I8
def test_i8_failures_recorded_and_recoverable(pipe, store):
    conn = store._conn()
    conn.execute("CREATE TRIGGER boom BEFORE INSERT ON violations WHEN NEW.rule_id='CLM-RISKFREE' BEGIN SELECT RAISE(ABORT,'disk full'); END")
    recs = mixed(8)
    s = pipe.run_records(recs)
    assert s.failed > 0
    open_rows = store.query("SELECT id,raw,recoverable FROM errors WHERE stage='storage' AND resolved=0")
    assert len(open_rows) == s.failed and all(r["recoverable"] == 1 and r["raw"] for r in open_rows)
    assert check_failures_recorded(store).passed
    conn.execute("DROP TRIGGER boom")             # fault cleared
    rs = pipe.retry_failed()
    assert rs.processed == s.failed and rs.failed == 0
    assert store.query("SELECT COUNT(*) c FROM calls")[0]["c"] == 8
    assert store.query("SELECT COUNT(*) c FROM errors WHERE stage='storage' AND resolved=0")[0]["c"] == 0
    assert pipe.retry_failed().input_count == 0     # idempotent


def test_i8_retry_while_still_failing_keeps_error_open(pipe, store):
    store._conn().execute("CREATE TRIGGER boom BEFORE INSERT ON violations BEGIN SELECT RAISE(ABORT,'down'); END")
    pipe.run_records([make_dict([("agent", "It is risk-free.")], call_id="R1")])
    r = pipe.retry_failed()
    assert r.failed == 1 and store.query("SELECT COUNT(*) c FROM errors WHERE resolved=0 AND stage='storage'")[0]["c"] >= 1


def test_verify_all_on_adversarial_batch(pipe, store, cfg):
    recs = mixed(50)
    pipe.run_records(recs)
    parsed = [CallRecord.model_validate(r) for r in recs if isinstance(r, dict) and r.get("call_id")]
    res = verify_all(store, cfg, records=parsed)
    assert all_pass(res) == [], [r.to_dict() for r in all_pass(res)]
