"""Reproducible synthetic benchmark. Measurements come from actual execution; nothing is hard-coded.

Reported:
  * per-call *analysis* latency (parse + validate + detect + score), percentiles from every call
  * end-to-end throughput (including batched SQLite writes) and analysis-only throughput
  * environment, seed, workload mix, invariant results, label-agreement metrics (caveated)
Not measured: network, concurrent writers, real transcripts, real ASR noise.
"""
from __future__ import annotations

import json
import os
import platform
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import numpy as np
import pandas as pd
import pydantic

from ..config.policy_models import load_policy_config
from ..config.settings import BENCHMARK_RESULTS
from ..invariants import verify_store_invariants
from ..processing import Pipeline
from ..reporting.analytics import latency_stats
from ..storage import SQLiteAuditStore
from .evaluation import evaluate_labels
from .generator import DatasetGenerator


def environment() -> dict:
    try:
        import resource  # POSIX only
        rss_mb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024
    except Exception:  # Windows
        rss_mb = None
    return {"python": sys.version.split()[0], "platform": platform.platform(), "machine": platform.machine(),
            "cpu_count": os.cpu_count(), "pandas": pd.__version__, "numpy": np.__version__, "pydantic": pydantic.VERSION,
            "sqlite_journal": "WAL", "workers": 1, "max_rss_mb_after_run": rss_mb}


def run_benchmark(n: int = 100_000, seed: int = 42, batch_size: int = 500, db_path: Optional[Path] = None,
                  out_path: Optional[Path] = BENCHMARK_RESULTS, progress: bool = False) -> dict:
    cfg = load_policy_config()
    tmpdir = None
    if db_path is None:
        tmpdir = tempfile.TemporaryDirectory()
        db_path = Path(tmpdir.name) / "benchmark.db"
    elif Path(db_path).exists():
        Path(db_path).unlink()
    store = SQLiteAuditStore(db_path)
    pipe = Pipeline(store, cfg, batch_size=batch_size)

    gen = DatasetGenerator(seed=seed, total=n)
    t0 = time.perf_counter()
    items = list(gen.generate())
    gen_seconds = time.perf_counter() - t0
    truth = {g.call_id: (g.scenario, g.expected) for g in items if g.call_id}
    scen_counts = pd.Series([g.scenario for g in items]).value_counts().to_dict()
    text = "\n".join(g.line for g in items)
    input_bytes = len(text.encode("utf-8"))
    del items

    summary = pipe.run_text(text, source=f"benchmark-seed{seed}-n{n}")
    inv = verify_store_invariants(store)
    lat = latency_stats(r["latency_us"] for r in store.query("SELECT latency_us FROM calls"))
    quality = evaluate_labels(store, truth)
    sev = {r["severity"]: r["c"] for r in store.query("SELECT severity, COUNT(*) c FROM violations GROUP BY severity")}
    db_mb = Path(db_path).stat().st_size / 1e6 if Path(db_path).exists() else None

    result = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "parameters": {"n_records": n, "seed": seed, "batch_size": batch_size, "policy_version": cfg.policy_version,
                       "scenario_mix_generated": scen_counts, "input_megabytes": round(input_bytes / 1e6, 2)},
        "environment": environment(),
        "run_summary": summary.to_dict(),
        "timing": {
            "generation_seconds": round(gen_seconds, 3),
            "end_to_end_seconds": round(summary.wall_seconds, 3),
            "end_to_end_throughput_input_records_per_s": round(summary.input_count / summary.wall_seconds, 1),
            "analysis_seconds": round(summary.analysis_seconds, 3),
            "analysis_throughput_records_per_s": round(summary.input_count / summary.analysis_seconds, 1) if summary.analysis_seconds else None,
            "db_write_seconds": round(summary.db_seconds, 3),
            "daily_capacity_at_measured_throughput": int(summary.input_count / summary.wall_seconds * 86400),
        },
        "analysis_latency_ms_per_call": {k: round(v, 4) for k, v in lat.items()},
        "severity_counts": sev,
        "invariants": [r.to_dict() for r in verify_store_invariants(store)],
        "label_agreement": quality,
        "db_size_megabytes": round(db_mb, 1) if db_mb else None,
        "assumptions": [
            "Synthetic template data; transcripts are short (~10-20 turns) and text-only (no ASR noise).",
            "Single process, single thread; analysis is pure Python regex (CPU-bound, GIL-limited).",
            "SQLite in WAL mode on local disk; batch size as stated; one writer.",
            "Latency = parse+validate+detect+score per call (excludes DB write, which is amortised per batch).",
            "Label agreement measures agreement with author-written templates, not real-world accuracy.",
        ],
    }
    store.close()
    if tmpdir is not None:
        tmpdir.cleanup()
    if out_path is not None:
        Path(out_path).parent.mkdir(parents=True, exist_ok=True)
        Path(out_path).write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
    return result


def main(argv: Optional[list[str]] = None) -> None:
    import argparse
    ap = argparse.ArgumentParser(description="VoxGuard synthetic benchmark")
    ap.add_argument("--n", type=int, default=100_000)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--batch-size", type=int, default=500)
    ap.add_argument("--out", default=str(BENCHMARK_RESULTS))
    a = ap.parse_args(argv)
    r = run_benchmark(a.n, a.seed, a.batch_size, out_path=Path(a.out))
    t, l = r["timing"], r["analysis_latency_ms_per_call"]
    print(f"records={r['run_summary']['input_count']} processed={r['run_summary']['processed']} "
          f"quarantined={r['run_summary']['quarantined']} duplicates={r['run_summary']['duplicates']} failed={r['run_summary']['failed']}")
    print(f"end-to-end {t['end_to_end_seconds']}s  => {t['end_to_end_throughput_input_records_per_s']} records/s")
    print(f"latency ms: avg={l['avg_ms']} p50={l['p50_ms']} p95={l['p95_ms']} p99={l['p99_ms']}")
    print("invariants:", {i['id']: i['passed'] for i in r['invariants']})
    print(f"saved -> {a.out}")


if __name__ == "__main__":
    main()
