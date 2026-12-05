"""Analytics Engine: pandas views over the audit store (read-only)."""
from __future__ import annotations

import json
from typing import Any

import numpy as np
import pandas as pd

from ..storage.base import AuditStore

SEVERITIES = ["low", "medium", "high", "critical"]
CALL_COLS = ("call_id,agent_id,call_timestamp,source,run_id,turn_count,violation_count,risk_score,risk_level,"
             "needs_review,policy_version,latency_us,processed_at")


def calls_df(store: AuditStore) -> pd.DataFrame:
    df = pd.DataFrame(store.query(f"SELECT {CALL_COLS} FROM calls ORDER BY call_timestamp, call_id"))
    if df.empty:
        return pd.DataFrame(columns=CALL_COLS.split(","))
    df["call_timestamp"] = pd.to_datetime(df["call_timestamp"], utc=True)
    return df


def violations_df(store: AuditStore) -> pd.DataFrame:
    cols = ("v.id,v.call_id,v.policy_id,v.category,v.rule_id,v.severity,v.turn_index,v.speaker,v.evidence,v.explanation,"
            "v.detected_at,v.needs_review,v.policy_version,c.agent_id,c.call_timestamp")
    df = pd.DataFrame(store.query(f"SELECT {cols} FROM violations v JOIN calls c ON c.call_id=v.call_id ORDER BY v.id"))
    return df if not df.empty else pd.DataFrame(columns=cols.replace("v.", "").replace("c.", "").split(","))


def errors_df(store: AuditStore) -> pd.DataFrame:
    df = pd.DataFrame(store.query("SELECT id,run_id,call_id,stage,error_type,message,line_no,source,recoverable,resolved,recorded_at FROM errors ORDER BY id"))
    return df if not df.empty else pd.DataFrame(columns=["id", "run_id", "call_id", "stage", "error_type", "message", "line_no", "source", "recoverable", "resolved", "recorded_at"])


def audit_df(store: AuditStore, limit: int = 5000) -> pd.DataFrame:
    return pd.DataFrame(store.query("SELECT id,ts,run_id,event,call_id,detail FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)))


def runs_df(store: AuditStore) -> pd.DataFrame:
    rows = store.query("SELECT run_id,source,policy_version,started_at,finished_at,status,summary_json FROM runs ORDER BY started_at")
    out = []
    for r in rows:
        s = json.loads(r.pop("summary_json") or "{}")
        out.append({**r, **{k: s.get(k) for k in ("input_count", "processed", "duplicates", "conflicts", "quarantined", "failed", "flagged", "wall_seconds", "analysis_seconds", "db_seconds")}})
    return pd.DataFrame(out)


def latency_stats(latencies_us: Any) -> dict[str, float]:
    a = np.asarray(list(latencies_us), dtype=float)
    if a.size == 0:
        return {"count": 0, "avg_ms": 0.0, "p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0, "max_ms": 0.0}
    p50, p95, p99 = np.percentile(a, [50, 95, 99])
    return {"count": int(a.size), "avg_ms": float(a.mean() / 1000), "p50_ms": float(p50 / 1000),
            "p95_ms": float(p95 / 1000), "p99_ms": float(p99 / 1000), "max_ms": float(a.max() / 1000)}


def kpis(store: AuditStore) -> dict[str, Any]:
    one = lambda sql: store.query(sql)[0]  # noqa: E731
    c = one("SELECT COUNT(*) n, SUM(violation_count>0) flagged, SUM(needs_review) review, COALESCE(AVG(risk_score),0) avg_risk FROM calls")
    v = one("SELECT COUNT(*) n FROM violations")
    q = one("SELECT SUM(stage='ingestion') quarantined, SUM(stage IN ('storage','processing') AND resolved=0) failures_open, "
            "SUM(stage='dedupe') conflicts FROM errors")
    d = one("SELECT COUNT(*) n FROM audit_log WHERE event='duplicate_skipped'")
    lat = latency_stats(r["latency_us"] for r in store.query("SELECT latency_us FROM calls"))
    last = store.query("SELECT summary_json FROM runs WHERE status!='running' AND source!='retry' ORDER BY started_at DESC LIMIT 1")
    thr = None
    if last:
        s = json.loads(last[0]["summary_json"] or "{}")
        if s.get("wall_seconds"):
            thr = (s.get("input_count") or 0) / s["wall_seconds"]
    n = c["n"] or 0
    return {
        "calls_processed": n, "calls_flagged": int(c["flagged"] or 0), "flag_rate": (c["flagged"] or 0) / n if n else 0.0,
        "total_violations": v["n"], "calls_needing_review": int(c["review"] or 0), "avg_risk_score": float(c["avg_risk"] or 0),
        "quarantined_records": int(q["quarantined"] or 0), "open_failures": int(q["failures_open"] or 0),
        "conflicting_duplicates": int(q["conflicts"] or 0), "duplicates_skipped": d["n"],
        "latency": lat, "last_run_throughput_cps": thr,
    }


def severity_distribution(store: AuditStore) -> pd.DataFrame:
    df = pd.DataFrame(store.query("SELECT severity, COUNT(*) AS count FROM violations GROUP BY severity"))
    base = pd.DataFrame({"severity": SEVERITIES})
    return base.merge(df, on="severity", how="left").fillna({"count": 0}).astype({"count": int}) if not df.empty else base.assign(count=0)


def policy_distribution(store: AuditStore) -> pd.DataFrame:
    return pd.DataFrame(store.query("SELECT policy_id, category, severity, COUNT(*) AS count FROM violations GROUP BY policy_id, category, severity ORDER BY policy_id"))


def trend_df(store: AuditStore) -> pd.DataFrame:
    return pd.DataFrame(store.query(
        "SELECT substr(c.call_timestamp,1,10) AS day, COUNT(DISTINCT c.call_id) AS calls, "
        "COUNT(DISTINCT CASE WHEN c.violation_count>0 THEN c.call_id END) AS flagged_calls, "
        "COALESCE(SUM(c.violation_count),0) AS violations, COUNT(DISTINCT CASE WHEN c.needs_review=1 THEN c.call_id END) AS review_calls "
        "FROM calls c GROUP BY day ORDER BY day"))
