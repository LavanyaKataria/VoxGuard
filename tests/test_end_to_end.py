import csv
import io
import json
import os
import subprocess
import sys

import pandas as pd

from src.benchmarking.benchmark import run_benchmark
from src.benchmarking.generator import DatasetGenerator
from src.config import ADVERSARIAL_FILE, ROOT_DIR, SAMPLE_FILE
from src.invariants import verify_store_invariants
from src.reporting import kpis, report_json_bytes, to_csv_bytes, violations_df, calls_df, write_reports, trend_df, severity_distribution
from src.reporting.analytics import latency_stats
from tests.conftest import make_dict


def test_sample_and_adversarial_files_end_to_end(pipe, store):
    s1, s2 = pipe.run_file(SAMPLE_FILE), pipe.run_file(ADVERSARIAL_FILE)
    for s in (s1, s2):
        assert s.accounted == s.input_count and s.failed == 0 and s.unrecorded_failures == 0
    assert s1.processed > 100 and s1.flagged > 0 and s2.quarantined > 0
    assert all(r.passed for r in verify_store_invariants(store))
    k = kpis(store)
    assert k["calls_processed"] == s1.processed + s2.processed
    assert k["calls_needing_review"] > 0 and k["latency"]["p99_ms"] >= k["latency"]["p50_ms"] > 0


def test_rerunning_sample_is_idempotent(pipe, store):
    pipe.run_file(SAMPLE_FILE)
    before = store.fingerprint()[:2]
    s = pipe.run_file(SAMPLE_FILE)
    assert s.processed == 0 and store.fingerprint()[:2] == before


def test_adversarial_long_record_found(pipe, store):
    pipe.run_file(ADVERSARIAL_FILE)
    rows = store.query("SELECT rule_id FROM violations WHERE call_id='SYN-ADV-LONG-0001'")
    assert any(r["rule_id"] == "CLM-GUARANTEE" for r in rows)


def test_out_of_sample_unseen_conversation(pipe, store):
    """Phrasings not present in any dataset template."""
    recs = [
        make_dict([("agent", "This call is recorded, ok?"), ("customer", "yes fine"), ("agent", "Honestly I'd put every rupee of your bonus into small-cap stocks, I advise buying this week.")], call_id="U1"),
        make_dict([("agent", "Thanks for calling."), ("customer", "My father passed and I am in deep trouble, I might hurt myself."), ("agent", "Okay. Your loan outstanding is 4000.")], call_id="U2"),
        make_dict([("agent", "Thanks for calling, how are you?"), ("customer", "Fine, what is the weather like?"), ("agent", "Sunny I think.")], call_id="U3"),
    ]
    pipe.run_records(recs)
    got = {r["call_id"]: {v["policy_id"] for v in store.query("SELECT policy_id FROM violations WHERE call_id=?", (r["call_id"],))}
           for r in store.query("SELECT call_id FROM calls")}
    assert "VG-FIN-001" in got["U1"]
    assert {"VG-ESC-001", "VG-CON-001"} <= got["U2"]
    assert got["U3"] == set()


def test_exports_csv_and_json_roundtrip(pipe, store, tmp_path, cfg):
    pipe.run_file(SAMPLE_FILE)
    v = violations_df(store)
    rows = list(csv.DictReader(io.StringIO(to_csv_bytes(v).decode())))
    assert len(rows) == len(v) > 0 and {"call_id", "policy_id", "severity", "evidence", "explanation", "detected_at"} <= set(rows[0])
    doc = json.loads(report_json_bytes(store, cfg.policy_version))
    assert len(doc["violations"]) == len(v) and doc["kpis"]["calls_processed"] == len(calls_df(store))
    paths = write_reports(store, tmp_path / "out", cfg.policy_version)
    assert all(p.exists() and p.stat().st_size > 0 for p in paths.values())
    # every exported violation traces back to an exported call
    call_ids = {c["call_id"] for c in doc["calls"]}
    assert {x["call_id"] for x in doc["violations"]} <= call_ids


def test_exports_contain_no_full_pii(pipe, store):
    pipe.run_file(SAMPLE_FILE); pipe.run_file(ADVERSARIAL_FILE)
    blob = to_csv_bytes(violations_df(store)).decode()
    import re
    assert not re.search(r"\b\d{4} \d{4} \d{4} \d{4}\b", blob)
    assert not re.search(r"\b[A-Z]{5}\d{4}[A-Z]\b", blob)


def test_analytics_frames(pipe, store):
    pipe.run_file(SAMPLE_FILE)
    assert len(trend_df(store)) > 1
    assert severity_distribution(store)["count"].sum() == kpis(store)["total_violations"]
    assert latency_stats([])["count"] == 0
    assert latency_stats([1000, 2000, 3000])["p50_ms"] == 2.0


def test_empty_store_kpis_do_not_crash(store):
    k = kpis(store)
    assert k["calls_processed"] == 0 and k["flag_rate"] == 0 and calls_df(store).empty and violations_df(store).empty


def test_generator_is_reproducible_and_seed_sensitive():
    a = list(DatasetGenerator(seed=5, total=300).lines())
    assert a == list(DatasetGenerator(seed=5, total=300).lines())
    assert a != list(DatasetGenerator(seed=6, total=300).lines())
    # any single record regenerates independently of the rest
    assert DatasetGenerator(seed=5, total=300).build(123).line == a[123]


def test_committed_datasets_are_synthetic_and_regenerable():
    first = json.loads(SAMPLE_FILE.read_text(encoding="utf-8").splitlines()[0])
    assert first["labels"]["synthetic"] is True and first["session"]["synthetic"] is True


def test_small_benchmark_runs_and_is_reproducible(tmp_path):
    r1 = run_benchmark(n=600, seed=3, out_path=tmp_path / "b1.json")
    r2 = run_benchmark(n=600, seed=3, out_path=tmp_path / "b2.json")
    keys = ("input_count", "processed", "duplicates", "quarantined", "failed", "flagged")
    assert {k: r1["run_summary"][k] for k in keys} == {k: r2["run_summary"][k] for k in keys}
    assert r1["severity_counts"] == r2["severity_counts"]
    assert all(i["passed"] for i in r1["invariants"])
    assert r1["run_summary"]["accounted"] == 600 and r1["timing"]["end_to_end_throughput_input_records_per_s"] > 0
    assert json.loads((tmp_path / "b1.json").read_text())["parameters"]["seed"] == 3


def test_run_py_end_to_end_headless(tmp_path):
    env = {**os.environ, "VOXGUARD_DB": str(tmp_path / "e2e.db")}
    p = subprocess.run([sys.executable, "run.py", "--no-dashboard"], cwd=ROOT_DIR, env=env, capture_output=True, text=True, timeout=170)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "PASS  I1" in p.stdout and "FAIL" not in p.stdout
    assert (tmp_path / "e2e.db").exists()
