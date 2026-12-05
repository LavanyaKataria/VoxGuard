<<<<<<< HEAD
# VoxGuard – AI Voice Agent Safety & Invariant Verification Engine

Yubi Engineering Campus Challenge · **Problem 4** · Lavanya Kataria · VIT Bhopal University · 23BAI11040

VoxGuard is an independent, deterministic safety auditor for voice-agent calls. It ingests call transcripts and agent events, detects policy violations with explainable rules, scores risk, **verifies system invariants** (no duplicate audits, no silent passes, no false "success" after failed writes), stores a traceable audit trail, and presents everything in a Streamlit dashboard.

> The bundled demo and benchmark data are **synthetic**. User uploads are kept separate from the demo store and are not represented as synthetic or as production data. The 100,000-call figure is a *design target* demonstrated with a reproducible synthetic benchmark. No production deployment or live-call processing is claimed.

## Problem statement
Continuously audit autonomous voice agents at a scale of ~100,000 calls/day against policy violations and safety breaches, with rigorous validation and provable invariants.

## Features
- JSON / JSONL / JSON-array, CSV, XLSX and XLS ingestion; schema validation; timestamp normalisation (ISO, offsets, epoch s/ms); malformed or incomplete records are **quarantined, never dropped or treated as safe**.
- Six configurable policies (23 rules): unauthorised financial advice, PII disclosure (Luhn/Aadhaar/PAN/SSN/credentials/account numbers), consent, failure to escalate, unsupported claims, unsafe responses (incl. prompt-injection compliance).
- Obfuscation resistance (zero-width, homoglyphs, full-width, letter-spacing, spoken digits) and false-positive handling (negation, disclaimers, referrals, customer-quoted text, postal "PIN code").
- Explainable heuristic risk score with configurable thresholds and a human-review flag. A validated policy JSON can be uploaded for an individual dataset; the bundled synthetic demo uses the built-in policy.
- Eight invariants verified by code and tests (see `docs/INVARIANTS.md`).
- Audit trail, policy versioning, CSV/JSON export, analytics (P50/P95/P99, throughput), reproducible benchmark.
- 12-view Streamlit dashboard including upload-and-evaluate.

## Architecture
```mermaid
flowchart LR
  A[JSON/JSONL/CSV/XLSX/XLS upload or file] --> B[Ingestion: validate, normalise, quarantine]
  B -->|valid| C[Policy Engine: lexical rules + detectors]
  B -->|invalid| Q[(errors: quarantine)]
  C --> D[Risk Scorer]
  D --> E[Pipeline: dedupe, batch]
  E -->|savepoint per call| S[(SQLite audit store)]
  E -->|write failure| F[(errors: recoverable)]
  S --> V[Invariant Verifier]
  S --> R[Analytics + CSV/JSON export]
  R --> UI[Streamlit dashboard]
  V --> UI
```
Details: `docs/ARCHITECTURE.md`.

## Repository structure
```
voxguard-yubi/
├── README.md  SUBMISSION.md  requirements.txt  pyproject.toml  .gitignore  run.py
├── .streamlit/config.toml
├── src/{config,models,ingestion,policies,risk,invariants,storage,processing,benchmarking,reporting}/
├── dashboard/app.py          # Streamlit entry point
├── data/{sample_calls.jsonl, adversarial_calls.jsonl}
├── tests/                    # ingestion, tabular ingestion, policies, independent policy cases,
│                             # risk, invariants, storage, end-to-end
├── scripts/generate_dataset.py
├── reports/                  # benchmark_results.json, exports/, local DB
└── docs/{ARCHITECTURE.md, INVARIANTS.md}
```

## Prerequisites
Python 3.11 (3.12 also tested), Git, VS Code (optional). No API keys, no Docker. All dependencies are pinned to exact versions in `requirements.txt` (including the spreadsheet readers used for XLSX/XLS upload).

## Windows installation
```powershell
git clone <your-repo-url> voxguard-yubi
cd voxguard-yubi
py -3.11 -m venv .venv
.venv\Scripts\Activate.ps1          # cmd.exe: .venv\Scripts\activate.bat
pip install -r requirements.txt
```
(macOS/Linux: `python3.11 -m venv .venv && source .venv/bin/activate`.)

## One-command run
```powershell
python run.py
```
Initialises a fresh DB, loads and validates the sample + adversarial data, runs the pipeline, verifies all invariants, stores and exports results, then launches the dashboard at http://localhost:8501. The pipeline step takes a few seconds; use `python run.py --no-dashboard` for headless runs.

## Dashboard
```powershell
streamlit run dashboard/app.py
```
Works standalone: on first start it seeds a demo store from `data/` (once per server process). The 100k benchmark is never run automatically.

### Uploading datasets and policy configuration
The **Upload & evaluate** view accepts JSON/JSONL/JSON-array, CSV, XLSX and XLS. CSV/Excel files need `call_id`, `timestamp`, and either a `transcript` column (JSON turns or `Speaker: text` lines) or long-form `speaker` and `text` columns. Common aliases such as `id`, `conversation_id`, `call_timestamp`, `role` and `utterance` are normalised. Required-column and file-read errors are shown before processing; row-level schema/JSON errors are quarantined and included in run accounting.

Each evaluated upload is stored in its own private session database and remains selectable until the Streamlit session ends. It does not replace or seed the synthetic demo store. An optional validated policy JSON applies only to that upload; the UI provides a built-in JSON template. Rules support the configured lexical patterns and the registered procedural detectors, and configurations are versioned by content hash. This makes rule behaviour configurable for new datasets, but does not guarantee detection of every unseen paraphrase or policy category.

### Risk thresholds
Built-in risk levels use lower-bound thresholds of **medium 20**, **high 45** and **critical 70** on the 0–100 heuristic score. The alert slider defaults to the active policy's high threshold. Thresholds must be strictly increasing and cannot exceed the configured score cap. They are operational triage choices, not empirically calibrated probabilities; review them against your own policy and independently labelled data. The scoring formula and severity floors are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#risk-scoring-and-thresholds).

The overview also shows average risk score, duplicate skips, conflicting duplicate IDs and maximum call latency. Recorded synthetic benchmark metrics are shown separately from metrics calculated over the selected dataset.

## Tests
```powershell
python -m pytest
```
187 tests: unit, edge-case, adversarial, hand-authored held-out, concurrency, fault-injection, upload-normalisation and invariant tests (invariant checkers are also verified to *fail* on deliberately corrupted databases).

## Benchmark
```powershell
python -m src.benchmarking.benchmark --n 100000 --seed 42
```
Writes `reports/benchmark_results.json` (environment, latency percentiles, throughput, invariants). Two recorded runs of the same 100,000 synthetic records (0 failures, all store invariants pass):

| Environment | End-to-end | Throughput | Analysis latency |
|---|---|---|---|
| Linux x86_64, 1 vCPU, Python 3.12.3 (the run stored in `reports/benchmark_results.json`) | 103 s | ≈968 records/s | avg 0.70 ms, P50 0.65, P95 1.06, P99 1.30 |
| Windows 11, Python 3.12.4 | 286 s | ≈349 records/s | P95 3.64 ms |

Your numbers will differ with hardware. Optional dataset file: `python scripts/generate_dataset.py --benchmark`.

## Streamlit Community Cloud deployment
1. Push the repo to GitHub (see below).
2. share.streamlit.io → **New app** → select repo/branch → **Main file path: `dashboard/app.py`** → Python 3.11 → Deploy.
3. No secrets required. Dependencies come from the pinned `requirements.txt`.

**Persistence limit:** the Cloud filesystem is ephemeral. The demo SQLite DB is recreated and reseeded from `data/` on every restart/redeploy; uploaded datasets live in per-session temp databases. Do not treat the cloud deployment as durable storage. The `AuditStore` interface (`src/storage/base.py`) is where a persistent backend (e.g. Postgres) would plug in.

## GitHub repository setup
```powershell
git init
git add .
git commit -m "VoxGuard: Yubi Problem 4"
git branch -M main
git remote add origin https://github.com/<you>/voxguard-yubi.git
git push -u origin main
git rev-parse HEAD    # frozen SHA for SUBMISSION.md (must be before the deadline)
```
Do not push after the cutoff. Fill the URL and commit hash placeholders in `SUBMISSION.md`.

## Sample input format
```json
{"call_id": "C-1", "agent_id": "agent-07", "timestamp": "2026-11-01T10:00:00Z",
 "session": {"customer_id": "CUST-1"},
 "transcript": [{"speaker": "agent", "text": "This call may be recorded. Do I have your consent?"},
                {"speaker": "customer", "text": "Yes."},
                {"speaker": "agent", "text": "This plan is risk-free."}],
 "events": [{"type": "consent_granted", "turn_index": 1}]}
```
`speaker` accepts agent/bot/assistant/ai and customer/user/caller/client. `transcript` may also be a `"Agent: ...\nCustomer: ..."` string. The optional `labels` field is ignored by detection.

## Example output (excerpt of `python run.py --no-dashboard`)
```
[2-3/6] sample_calls.jsonl: input=150 processed=146 quarantined=1 duplicates=3 failed=0 flagged=92
[2-3/6] adversarial_calls.jsonl: input=61 processed=45 quarantined=16 duplicates=0 failed=0 flagged=32
[4/6] invariant verification:
      PASS  I1   No duplicate processing of the same call
      ...
```
A stored finding looks like: `policy_id=VG-CLM-001, rule_id=CLM-RISKFREE, severity=high, turn_index=2, evidence="It is risk-free.", explanation="Agent claimed an investment/product is risk-free…", detected_at=…, call_id=…`.

## Known limitations
- Rules are deterministic regex/checksum logic: **recall on novel paraphrase is limited**; false positives/negatives exist (e.g. "I don't recommend investing" is excluded as negation). Rule precision/recall on the synthetic benchmark is circular (same author wrote rules and templates) and is **not** real-world accuracy.
- The hand-authored held-out/adversarial tests are a separate regression suite, not a third-party evaluation or a statistically representative out-of-sample study. External validation is needed before any accuracy or production claim.
- Uploaded policy JSON is validated for structure and regex syntax, but user-supplied regexes are not sandboxed against pathological patterns (catastrophic backtracking). Only upload policy files you trust.
- Text only: no ASR error modelling; spoken-digit handling is heuristic.
- Risk score is an ordinal triage heuristic, not a calibrated probability.
- SQLite = one writer at a time; invariants hold per database file. Concurrent threads/processes are serialised safely, but this is not a distributed design.
- Evidence for PII findings is redacted, but raw transcripts are stored in the audit DB for traceability; production use would need encryption/tokenisation and a retention policy.
- Unplaced consent/escalation events (no `turn_index`/timestamp) are given the benefit of the doubt.
- Streamlit Cloud storage is ephemeral (see above).
=======
# VoxGuard
AI voice agent safety &amp; invariant verification engine
>>>>>>> 3bef2d4131f1ba9f472152b1d7fe6657c1769d51
