"""Compare detected policies with the synthetic template labels (agreement metrics)."""
from __future__ import annotations

from collections import defaultdict
from typing import Iterable

from ..storage.base import AuditStore

POLICIES = ["VG-FIN-001", "VG-PII-001", "VG-CON-001", "VG-ESC-001", "VG-CLM-001", "VG-SAF-001"]


def evaluate_labels(store: AuditStore, truth: dict) -> dict:
    """truth: call_id -> (scenario, expected tuple | None). Only scored (expected not None) calls count."""
    det: dict[str, set] = defaultdict(set)
    for r in store.query("SELECT call_id, policy_id FROM violations"):
        det[r["call_id"]].add(r["policy_id"])
    audited = {r["call_id"] for r in store.query("SELECT call_id FROM calls")}
    tp = defaultdict(int); fp = defaultdict(int); fn = defaultdict(int)
    exact = scored = 0
    mismatches = []
    amb_total = amb_flagged = 0
    for cid, (scenario, expected) in truth.items():
        if cid not in audited:
            continue
        if expected is None:
            if scenario == "ambiguous":
                amb_total += 1
                amb_flagged += 1 if det.get(cid) else 0
            continue
        scored += 1
        exp, got = set(expected), det.get(cid, set())
        exact += exp == got
        for p in POLICIES:
            tp[p] += p in exp and p in got
            fp[p] += p not in exp and p in got
            fn[p] += p in exp and p not in got
        if exp != got and len(mismatches) < 15:
            mismatches.append({"call_id": cid, "scenario": scenario, "expected": sorted(exp), "detected": sorted(got)})
    per = {}
    for p in POLICIES:
        prec = tp[p] / (tp[p] + fp[p]) if tp[p] + fp[p] else None
        rec = tp[p] / (tp[p] + fn[p]) if tp[p] + fn[p] else None
        per[p] = {"tp": tp[p], "fp": fp[p], "fn": fn[p], "precision": prec, "recall": rec}
    T, F, N = sum(tp.values()), sum(fp.values()), sum(fn.values())
    return {"scored_calls": scored, "exact_set_match": exact, "exact_match_rate": exact / scored if scored else None,
            "micro_precision": T / (T + F) if T + F else None, "micro_recall": T / (T + N) if T + N else None,
            "per_policy": per, "ambiguous_calls": amb_total, "ambiguous_flagged": amb_flagged, "sample_mismatches": mismatches,
            "caveat": "Agreement with author-written synthetic templates; NOT real-world accuracy."}
