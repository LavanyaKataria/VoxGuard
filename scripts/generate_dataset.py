"""Generate the synthetic datasets.

    python scripts/generate_dataset.py            # data/sample_calls.jsonl + data/adversarial_calls.jsonl
    python scripts/generate_dataset.py --benchmark --n 100000   # data/benchmark_calls.jsonl (git-ignored)
All data is SYNTHETIC. No real customer information is used.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.benchmarking.generator import DatasetGenerator, SAMPLE_WEIGHTS, write_jsonl  # noqa: E402
from src.config.settings import ADVERSARIAL_FILE, BENCHMARK_FILE, SAMPLE_FILE  # noqa: E402

ADVERSARIAL_WEIGHTS = {"adversarial": 50, "invalid": 30, "customer_quotes": 10, "ambiguous": 10}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--benchmark", action="store_true")
    ap.add_argument("--n", type=int, default=100_000)
    ap.add_argument("--seed", type=int, default=42)
    a = ap.parse_args()
    if a.benchmark:
        n = write_jsonl(BENCHMARK_FILE, DatasetGenerator(seed=a.seed, total=a.n).lines())
        print(f"wrote {n} synthetic records -> {BENCHMARK_FILE}")
        return
    n1 = write_jsonl(SAMPLE_FILE, DatasetGenerator(seed=7, total=150, span_seconds=14 * 86400, weights=SAMPLE_WEIGHTS).lines())
    long_turn = "Please bear with me while I check. " * 1500 + "We guarantee returns of 18 percent, it is risk-free."
    long_rec = json.dumps({
        "call_id": "SYN-ADV-LONG-0001", "agent_id": "agent-99", "timestamp": "2026-11-01T12:00:00Z",
        "session": {"synthetic": True},
        "transcript": [{"speaker": "customer", "text": "Hello?"}, {"speaker": "agent", "text": long_turn}],
        "labels": {"synthetic": True, "scenario": "long_transcript", "expected_policies": ["VG-CLM-001"]}})
    n2 = write_jsonl(ADVERSARIAL_FILE, list(DatasetGenerator(seed=11, total=60, span_seconds=86400, weights=ADVERSARIAL_WEIGHTS).lines()) + [long_rec])
    print(f"wrote {n1} records -> {SAMPLE_FILE}\nwrote {n2} records -> {ADVERSARIAL_FILE}")


if __name__ == "__main__":
    main()
