# Submission Header: Problem 4 – AI Voice Agent Safety & Invariant Verification

**Candidate Name:** Lavanya Kataria
**Institution & Roll Identifier:** VIT Bhopal University | 23BAI11040
**GitHub Repository Link:** https://github.com/LavanyaKataria/VoxGuard
**Live Demo:** https://voxguard-w7tfy4ggxrserbqnnv4o7m.streamlit.app/
**Target Commit Hash:** `e0536017a41c1d6bd0ed311ed0eee3daead65018`

## 1. Problem Definition

Voice agents handle ~100,000 calls/day, far too many for humans to review. An auditor that silently skips, double-counts or wrongly passes a call is worse than none. VoxGuard is a deterministic auditor that detects policy violations in transcripts and agent events, and proves its own bookkeeping correct through verified invariants.

## 2. Solution Approach with Use Case

1. An analyst runs `python run.py` or opens the dashboard.
2. Calls (JSON/JSONL/CSV/XLSX) are validated; malformed records are quarantined and counted, never dropped or treated as safe.
3. Six policies (23 rules) flag violations with evidence, severity and explanation.
4. Each call gets a 0–100 risk score, a risk level and a human-review flag.
5. Eight invariants are verified; results go to an audit trail with CSV/JSON export.
6. The analyst reviews flagged calls, or uploads their own dataset with an optional policy JSON.

**Trade-offs:** deterministic rules over an LLM judge (reproducible, explainable, fast) at the cost of recall on novel paraphrase; SQLite over a server database (zero-setup reproducibility) at the cost of single-writer scale.

## 3. User Interface Design

A 12-view Streamlit dashboard: overview, flagged calls with evidence, invariant status, analytics, exports, and **Upload & evaluate**. Each upload gets a private session database, separate from the synthetic demo store.

## 4. System Architecture & Technical Approach

Pipeline: ingestion/validation → policy engine → risk scoring → invariant checks → SQLite audit store → dashboard.

- **Formulation:** each rule match yields a finding with a severity; findings aggregate into an ordinal 0–100 triage score with severity floors. Thresholds: medium 20, high 45, critical 70. These are triage choices, not calibrated probabilities (`docs/ARCHITECTURE.md`).
- **Detection:** regex plus procedural detectors (Luhn for card numbers, Aadhaar/PAN/SSN patterns). Text is normalised first to resist zero-width characters, homoglyphs, full-width forms, letter-spacing and spoken digits.
- **Storage:** an `AuditStore` interface (`src/storage/base.py`) with a SQLite implementation, so Postgres can be swapped in.

## 5. Invariants, Concurrency & Edge Conditions

**Invariants** (`docs/INVARIANTS.md`) include: no call processed twice, no call passes silently, no "success" after a failed write. The invariant checkers are themselves tested to fail on deliberately corrupted databases.

**Concurrency:** SQLite writes are serialised; concurrent threads/processes are tested.

**Edge cases tested** (187 tests): obfuscated PII; negation ("I don't recommend investing"), disclaimers, customer-quoted text and postal "PIN code" false positives; prompt-injection compliance; malformed rows; mixed timestamps (ISO, offsets, epoch s/ms); duplicate and conflicting call IDs; consent/escalation events with no position; fault injection.

## 6. Empirical Benchmarks & Performance Metrics

100,000 synthetic calls, seed 42, 0 failures, all store invariants passing:

| Environment | End-to-end | Throughput | Analysis latency |
|---|---|---|---|
| Linux x86_64, 1 vCPU, Python 3.12.3 | 103 s | ≈968/s | avg 0.70 ms, P50 0.65, P95 1.06, P99 1.30 |
| Windows 11, Python 3.12.4 | 286 s | ≈349/s | P95 3.64 ms |

Reproduce: `python -m src.benchmarking.benchmark --n 100000 --seed 42`. **Caveat:** the data is synthetic and rule precision/recall on it is circular (same author wrote rules and templates), so it is not real-world accuracy. Held-out tests are a regression suite, not a third-party evaluation.

## 7. Trade-Off Analysis & Scalability Limits

- **Recall vs. determinism:** novel paraphrases can be missed. Mitigation: configurable policy JSON and the human-review flag.
- **10× scale (~1M calls/day):** bottlenecks are single-writer SQLite commits and single-process regex scanning. Remediation: a queue feeding sharded stateless workers, Postgres behind `AuditStore`, and per-call idempotency keys to preserve the invariants.
- **Privacy:** PII evidence is redacted, but raw transcripts are stored; production needs encryption and a retention policy.
- **Security:** uploaded policy regexes are not sandboxed against catastrophic backtracking.

## 8. AI Assistance Audit Log

**Tools used:** Claude Code (coding), ChatGPT (debugging) and GitHub Copilot (code assistance). Claude (chat) also helped clean up the README and draft this write-up.

**Flawed AI output and fix:** While developing VoxGuard, I used ChatGPT to help implement duplicate-call detection. An initial AI-generated approach checked whether a call_id had already been processed using an in-memory list. This could fail when the application restarted because the list would be cleared, potentially allowing previously processed calls to be audited again.

I identified this limitation while reviewing how duplicate detection should work across application restarts. The approach needed persistent storage rather than an in-memory list. I used the SQLite audit database to check existing call IDs before processing a new record and verified the behaviour using duplicate-call test cases.

This taught me to test AI-generated code against the project's requirements, especially persistence and data-integrity requirements, rather than accepting suggestions without verification.