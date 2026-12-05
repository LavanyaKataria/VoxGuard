# Problem 4 – AI Voice Agent Safety & Invariant Verification

**Candidate Name:** Lavanya Kataria
**Institution & Roll Identifier:** VIT Bhopal University | 23BAI11040
**GitHub Repository Link:** `<PLACEHOLDER – add after publishing>`
**Target Commit Hash:** `<PLACEHOLDER – add frozen SHA>`

## 1. Problem Definition
An independent auditor for autonomous voice agents (design scale 100,000 calls/day). It must detect policy violations and prove safety properties of the audit itself: no call audited twice, no silent pass of bad data, no false "success" after failed writes. Bundled demo and benchmark data are synthetic; uploads are kept separate.

## 2. Solution Approach with use case
1. Analyst runs `python run.py`: sample and adversarial calls are ingested, evaluated, invariant-checked, stored, exported.
2. Dashboard shows KPIs, high-risk queue, transcripts with highlighted evidence, audit log, exports.
3. JSON/JSONL/CSV/Excel uploads are validated into private session stores; an optional policy JSON applies per upload.
4. Analyst reviews flagged calls; quarantined records stay visible.

Trade-offs: deterministic regex/checksum rules over an LLM judge (explainable, reproducible, offline, but lower paraphrase recall); SQLite over a server DB (zero setup, single writer).

## 3. User Interface Design
Streamlit, 12 views: overview, call monitor, violation explorer, high-risk alerts, policy analysis, trends, call inspector, audit log, upload and evaluate, exports, benchmark, invariants. Caching is keyed on a store fingerprint, so reruns do not reprocess.

## 4. System Architecture & Technical Approach
Pydantic ingestion (normalise timestamps and tabular layouts, quarantine bad input) → configurable `PolicyEngine` → `RiskScorer` → batched SQLite writes → analytics/reports.
- Six policies (financial advice, PII, consent, escalation, claims, unsafe responses), 23 rules, validated schema; invalid config fails fast. Policy version (semver + content hash) is stored per row.
- Text is NFKC-normalised, zero-width stripped, homoglyph-mapped, spoken digits converted; matching is per sentence with negation exclusions; Luhn checksum for cards; consent and escalation are state machines over ordered turns and events.
- Risk: per policy `criticality × Σ weight_i · 0.5^i`, summed, capped at 100, with severity floors so one critical finding cannot be diluted. Lower bounds: medium 20, high 45, critical 70 (configurable). A heuristic triage score, **not** a calibrated probability.
- Complexity: O(turns × rules) per call.

## 5. Invariants, Concurrency & Edge Conditions
Each checker is also tested against deliberately corrupted databases.
I1 one audit row per call. I2 `UNIQUE(call_id, fingerprint)`. I3 every high/critical finding has `needs_review=1`. I4 every input is processed, duplicate, conflict, quarantined or failed. I5 findings join to a real call and turn. I6 identical input and config give identical output (excluding `detected_at`). I7 failed writes are reported failed (savepoint per call; commit failure fails the batch). I8 failures are stored with payload and `retry_failed` recovers them.
Edge tests: empty transcripts, missing IDs, bad timestamps, duplicate and conflicting calls, malformed JSON, nesting bombs, 500 KB turns, Unicode evasion, prompt injection, negation, invalid configs, injected write failures, 8 concurrent writers.
Limits: SQLite serialises writers; guarantees hold per database file.

## 6. Empirical Benchmarks & Performance Metrics
`python -m src.benchmarking.benchmark`: 100,000 synthetic records, seed 42, batch 500, single process, SQLite WAL.
- Recorded run (Linux x86_64, 1 vCPU, Python 3.12.3): 97,157 audited, 976 duplicates, 1,867 quarantined, 0 failures; 103.3 s end-to-end (≈968 records/s); analysis latency avg 0.70, P50 0.65, P95 1.06, P99 1.30 ms; all store invariants pass.
- Re-run on Windows 11, Python 3.12.4: 286 s (≈349 records/s), P95 3.64 ms.
- Agreement with the generator's own labels is 100%, which is circular; it shows no regressions, **not** real-world accuracy. Hand-authored held-out tests are regression cases, not external validation.
Full JSON: `reports/benchmark_results.json`.

## 7. Trade-Off Analysis & Scalability Limits
Chose determinism over paraphrase recall; text-only (no ASR noise); raw records stored for traceability (248 MB per 100k).
At 10× (1M/day ≈ 12 calls/s average) CPU is not the limit (≈350–1,000 records/s per core measured); bottlenecks are single-writer SQLite, raw-transcript growth and paraphrase recall. Remediation: Postgres via the `AuditStore` interface, partitioned tables, queue plus stateless workers, object storage, and an LLM or classifier second stage behind the deterministic gate. Streamlit Cloud storage is ephemeral.

## 8. AI Assistance Audit Log (Mandatory)
Tool: Claude (Anthropic) generated code, tests and documents; I reviewed and ran them. Flaws found:
1. Letter-spacing regex turned "g-u-a-r-a-n-t-e-e a" into "guaranteea"; found by label mismatches; fixed per-separator, regression-tested.
2. `numpy==1.26.4` clashed with Streamlit's unpinned `pyarrow`; found by AppTest; pinned `pyarrow==18.1.0`.
3. Dashboard set a widget-bound session key after the widget existed; fixed with a pending-state pattern.
**My own entry:** `<describe one flaw you personally diagnosed>`