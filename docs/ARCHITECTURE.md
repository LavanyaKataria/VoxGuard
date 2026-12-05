# Architecture & Design Decisions

## Modules (src/)
| Module | Responsibility |
|---|---|
| `config` | Pydantic-validated policy config (`policy_models.py`), built-in policy (`default_policy.py`), portable paths. Policy version = `semver+sha256[:10]` of the config. |
| `models` | `CallRecord` (strict, untrusted input), result dataclasses. |
| `ingestion` | JSON/JSONL/array and CSV/XLS/XLSX parsing; every normalized item yields a record **or** a `Quarantined` (never dropped). |
| `policies` | Text normalisation, lexical rules, procedural detectors (Luhn, consent state machine, escalation), `PolicyEngine`. |
| `risk` | `RiskScorer` (formula in module docstring). |
| `storage` | `AuditStore` interface + `SQLiteAuditStore` (WAL, savepoints, unique constraints). |
| `processing` | `Pipeline`: dedupe, batching, failure recording, retry, run accounting. |
| `invariants` | Independent read-only invariant checkers. |
| `reporting` | pandas analytics, CSV/JSON export. |
| `benchmarking` | Deterministic synthetic generator, benchmark, label-agreement evaluation. |

## Data flow
`ingest_item → analyze (pure) → dedupe (run + DB) → save_batch (BEGIN IMMEDIATE; SAVEPOINT per call) → record failures → finish_run (conservation check)`.

## Why these technologies
- **Pydantic**: strict schema + clear error locations → precise quarantine reasons.
- **SQLite**: zero-setup, ACID, supports PK/UNIQUE/FK/CHECK constraints so invariants are enforced by the database, not only by code. Single-writer is the known cost.
- **Streamlit/Plotly**: one deployable Python app, no separate backend.
- **Regex + checksums over an LLM judge**: mandatory safety checks must be deterministic, explainable, offline and reproducible.

## Complexity
Per call: O(T·R) time (T turns, R rules, sentence-level regex with bounded sentence length) and O(T) memory. Per run: O(U) memory for U distinct call IDs (dedupe map), O(batch) pending rows.

## Determinism
Rules run in config order, findings are sorted and de-duplicated by fingerprint `sha256(call|policy|rule|turn|key)`; no clock, randomness or labels are read. `detected_at` comes from an injectable clock and is the only non-deterministic field.

## Risk scoring and thresholds
For each policy, findings are sorted by descending severity weight and discounted by the configured repeat decay. Contributions are multiplied by policy criticality, summed, then capped at the configured score cap. A high-severity finding has a configured minimum score of the medium threshold; a critical finding has a configured minimum score of the high threshold. The resulting level is determined by the configured lower bounds.

The built-in defaults are medium **20**, high **45**, critical **70**, and score cap **100**. The schema requires `0 < medium < high < critical <= score_cap`. The dashboard alert slider starts at the active configuration's high threshold but only filters that view. These are policy-selected triage thresholds, not fitted or calibrated probabilities. A JSON policy uploaded with a dataset is validated, content-versioned, and used for that dataset's detection and retry operations; it does not mutate the built-in policy or demo records.

## Tabular upload normalization
CSV uses UTF-8 through pandas; XLSX and XLS use the declared `openpyxl` and `xlrd` readers. Supported headers are normalized using aliases for call ID, timestamp, agent ID, transcript, speaker/role, text/utterance, turn order, and events. A call may be one row with a JSON transcript or `Speaker: text` lines, or long-form rows grouped by call ID and timestamp. The normalized objects enter the same Pydantic validation, pipeline, quarantine, and SQLite path as JSON input. Unsupported files and missing required headers fail before a run; malformed structured cells and schema-invalid rows are represented as quarantined inputs. Upload databases are private to the Streamlit session and separate from the synthetic demo database.

The repository's held-out policy cases are manually authored separately from the synthetic generator. They provide focused regression checks for new phrasing and custom rules, not independent third-party or statistically representative validation.

## Concurrency model
Analysis is pure; writes use `BEGIN IMMEDIATE` + `busy_timeout` + WAL, one connection per thread. Races on the same call resolve through the PK: the loser gets `duplicate`/`conflict` and writes nothing. Tested with 8 concurrent writer threads and 6 concurrent pipelines.

## Persistence on Streamlit Cloud
Ephemeral local disk: demo DB is recreated and reseeded on restart. The dashboard falls back to an in-memory store if the disk is unwritable.

## At 10× scale (not implemented, by design)
Postgres via `AuditStore`, partitioned tables, queue + worker pool, object storage for raw transcripts, a model-based second-stage classifier behind the deterministic gate. Kafka/Kubernetes are not warranted at the measured ~1,000 records/s per core.
