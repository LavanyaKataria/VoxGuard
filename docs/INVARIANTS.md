# Invariants: guarantees, enforcement, tests, limits

| # | Invariant | Enforcement | Verified by |
|---|---|---|---|
| I1 | No duplicate processing of a call | `calls.call_id` PK; in-run + DB dedupe by content hash; conflicting duplicate keeps original and records an error | `test_invariants.py::test_i1_*`, `test_storage.py` concurrency tests |
| I2 | No duplicate alerts for call+finding | `UNIQUE(call_id, fingerprint)`; one finding per rule per turn | `test_i2_*` |
| I3 | High/critical ⇒ human review | `needs_review` set at scoring; floors in risk formula | `test_i3_*` |
| I4 | Invalid input never passes as safe | Quarantine table; run conservation `processed+dup+conflict+quarantined+failed = input`; `calls.status CHECK('processed')` | `test_i4_*` |
| I5 | Findings traceable | FK to `calls`, `raw_json` retained, turn index validated, unredacted evidence ⊂ turn text | `test_i5_*` |
| I6 | Determinism | Pure analysis, sorted output, injected clock | `test_i6_*` |
| I7 | Failed write ≠ success | Savepoint per call; commit failure fails the whole batch; reported `processed` must equal stored rows | `test_i7_*` (trigger + commit fault injection) |
| I8 | Failures recoverable | `errors` row with raw payload, `recoverable=1`; `Pipeline.retry_failed()` | `test_i8_*` |

Each checker is also tested against a deliberately corrupted database, so a green result is meaningful.

## Limits (honest)
- Guarantees are per SQLite database file. Two separate DB files can audit the same call independently.
- If the *error-recording* write also fails (e.g. disk gone), the failure cannot be persisted; it is surfaced as `unrecorded_failures` in the run summary and flagged by I4, but it is not durable.
- WAL SQLite on network file systems is unsupported; multi-process writers are serialised by SQLite locks, with timeouts (30 s) turning extreme contention into `failed` (recoverable), never silent loss.
- A crash mid-run leaves a run in `running` state; I4 flags it. Items not yet committed are simply not audited and can be re-submitted (idempotent).
- I6 excludes `detected_at`.
