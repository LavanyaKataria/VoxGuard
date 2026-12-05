# VoxGuard – AI Voice Agent Safety & Invariant Verification Engine

**Yubi Engineering Campus Challenge · Problem 4 – AI Voice Agent Safety & Invariant Verification**

VoxGuard is a deterministic, explainable safety auditor for voice-agent calls. It ingests transcripts and agent events, detects policy violations, scores risk, verifies system invariants (no duplicate audits, no silent passes, no false "success" after failed writes), stores a traceable audit trail, and shows everything in a Streamlit dashboard. Target scale: ~100,000 calls/day.

**Live demo:** https://voxguard-w7tfy4ggxrserbqnnv4o7m.streamlit.app/

> Demo and benchmark data are synthetic. The 100k figure is a reproducible synthetic benchmark; no production deployment is claimed. Full write-up: `SUBMISSION.md`.

## One-command run

```bash
pip install -r requirements.txt   # all versions pinned; Python 3.11 (3.12 also tested)
python run.py                     # use `python run.py --no-dashboard` for headless
```

No API keys or Docker needed. `run.py` finishes in a few seconds (well under 3 minutes), then opens the dashboard at http://localhost:8501.

Windows setup: `py -3.11 -m venv .venv`, then `.venv\Scripts\Activate.ps1`, then the commands above. macOS/Linux: `python3.11 -m venv .venv && source .venv/bin/activate`.

## Architectural execution flow

```
JSON/JSONL/CSV/XLSX input
   -> schema validation + timestamp normalisation  (bad records quarantined, never dropped)
   -> policy engine: 6 policies / 23 rules, obfuscation-resistant
   -> explainable risk score (0-100) + human-review flag
   -> invariant verification (8 invariants)
   -> SQLite audit trail + CSV/JSON export
   -> Streamlit dashboard (12 views, incl. upload-and-evaluate)
```

More detail: `docs/ARCHITECTURE.md`, `docs/INVARIANTS.md`.

## Repository structure

```
├── README.md  SUBMISSION.md  requirements.txt  pyproject.toml  run.py
├── src/          # config, models, ingestion, policies, risk, invariants,
│                 # storage, processing, benchmarking, reporting
├── tests/        # unit, edge-case, adversarial, invariant, end-to-end
├── dashboard/app.py
├── data/         # sample_calls.jsonl, adversarial_calls.jsonl
├── scripts/generate_dataset.py
└── docs/
```

## Tests and invariant proof

```bash
python -m pytest
```

187 tests: unit, edge-case, adversarial, held-out, concurrency, fault-injection, upload-normalisation and invariant tests. Invariant checkers are also verified to fail on deliberately corrupted databases.

## Benchmark (100,000 synthetic calls)

```bash
python -m src.benchmarking.benchmark --n 100000 --seed 42
```

Writes `reports/benchmark_results.json`. Recorded runs (0 failures, all store invariants pass):

| Environment | End-to-end | Throughput | Analysis latency |
|---|---|---|---|
| Linux x86_64, 1 vCPU, Python 3.12.3 | 103 s | ≈968 records/s | avg 0.70 ms, P50 0.65, P95 1.06, P99 1.30 |
| Windows 11, Python 3.12.4 | 286 s | ≈349 records/s | P95 3.64 ms |

## Dashboard and uploads

```bash
streamlit run dashboard/app.py
```

The **Upload & evaluate** view accepts JSON/JSONL/JSON-array, CSV, XLSX and XLS (needs `call_id`, `timestamp`, and a transcript or `speaker`/`text` columns). Each upload gets its own private session database and an optional validated policy JSON applies only to that upload. Default risk thresholds: medium 20, high 45, critical 70 (triage choices, not calibrated probabilities).

Deployed on Streamlit Community Cloud (main file `dashboard/app.py`, no secrets). Select **Python 3.11** under Advanced settings: the pinned packages have no prebuilt wheels for newer Python versions. Storage is ephemeral (the demo DB is reseeded on restart).

## Submission steps

```bash
git add . && git commit -m "VoxGuard: Yubi Problem 4" && git push
git rev-parse HEAD     # frozen SHA for SUBMISSION.md; do not push after the 5:00 PM IST cutoff
```

## Known limitations

- Deterministic regex/checksum rules: recall on novel paraphrase is limited. Precision/recall on the synthetic benchmark is circular and is not real-world accuracy.
- Uploaded policy regexes are not sandboxed against catastrophic backtracking; upload only trusted files.
- Text only (no ASR error modelling); risk score is an ordinal heuristic.
- SQLite is single-writer; raw transcripts are stored in the audit DB (production would need encryption and a retention policy).
