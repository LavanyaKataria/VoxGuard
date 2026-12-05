"""One-command end-to-end run:  python run.py

1. initialise a fresh audit database   2. load + validate sample and adversarial data
3. run the safety evaluation pipeline  4. verify all invariants
5. store results + export reports      6. launch the Streamlit dashboard

Flags: --no-dashboard (CI/headless)   --keep-db (don't reset the database)   --port N
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from src.config import ADVERSARIAL_FILE, REPORTS_DIR, SAMPLE_FILE, default_db_path, load_policy_config  # noqa: E402
from src.ingestion import ParsedItem, decode_bytes, ingest_item, iter_items  # noqa: E402
from src.invariants import verify_all  # noqa: E402
from src.models.records import CallRecord  # noqa: E402
from src.processing import Pipeline  # noqa: E402
from src.reporting import kpis, write_reports  # noqa: E402
from src.storage import SQLiteAuditStore  # noqa: E402


def reset_db(path: Path) -> None:
    for suffix in ("", "-wal", "-shm"):
        p = Path(str(path) + suffix)
        if p.exists():
            p.unlink()


def main() -> int:
    ap = argparse.ArgumentParser(description="VoxGuard end-to-end sample evaluation")
    ap.add_argument("--no-dashboard", action="store_true")
    ap.add_argument("--keep-db", action="store_true")
    ap.add_argument("--port", type=int, default=8501)
    args = ap.parse_args()

    t0 = time.perf_counter()
    db_path = default_db_path()
    if not args.keep_db:
        reset_db(db_path)
    cfg = load_policy_config()
    store = SQLiteAuditStore(db_path)
    pipe = Pipeline(store, cfg)
    print(f"[1/6] initialised audit store: {db_path}\n      policy version: {cfg.policy_version}")

    summaries = []
    for f in (SAMPLE_FILE, ADVERSARIAL_FILE):
        if not f.exists():
            print(f"ERROR: missing dataset {f}. Run: python scripts/generate_dataset.py")
            return 2
        s = pipe.run_file(f)
        summaries.append(s)
        print(f"[2-3/6] {f.name}: input={s.input_count} processed={s.processed} quarantined={s.quarantined} "
              f"duplicates={s.duplicates} failed={s.failed} flagged={s.flagged} ({s.wall_seconds:.2f}s)")

    records = []
    for f in (SAMPLE_FILE, ADVERSARIAL_FILE):
        text, _ = decode_bytes(f.read_bytes())
        for item in iter_items(text, cfg.limits.max_record_chars):
            out = ingest_item(item, cfg.limits)
            if isinstance(out, CallRecord):
                records.append(out)
    results = verify_all(store, cfg, records=records)
    print("[4/6] invariant verification:")
    for r in results:
        print(f"      {'PASS' if r.passed else 'FAIL'}  {r.id:<4} {r.name} (checked {r.checked})")
    failed = [r for r in results if not r.passed]

    paths = write_reports(store, REPORTS_DIR / "exports", cfg.policy_version)
    k = kpis(store)
    print(f"[5/6] stored {k['calls_processed']} audited calls, {k['total_violations']} violations, "
          f"{k['calls_needing_review']} need human review, {k['quarantined_records']} quarantined")
    for name, p in paths.items():
        print(f"      exported {name}: {p.relative_to(ROOT)}")
    print(f"pipeline finished in {time.perf_counter() - t0:.1f}s")
    store.close()
    if failed:
        print("INVARIANT FAILURE - not launching dashboard")
        return 1
    if args.no_dashboard:
        print("[6/6] dashboard skipped (--no-dashboard). Launch with: streamlit run dashboard/app.py")
        return 0
    print(f"[6/6] launching dashboard on http://localhost:{args.port}  (Ctrl+C to stop)")
    env = {**os.environ, "VOXGUARD_DB": str(db_path)}
    try:
        return subprocess.call([sys.executable, "-m", "streamlit", "run", str(ROOT / "dashboard" / "app.py"),
                                "--server.port", str(args.port)], env=env, cwd=str(ROOT))
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
