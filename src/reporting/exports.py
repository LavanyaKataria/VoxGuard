"""CSV / JSON report export. Violation evidence is already PII-redacted at detection time."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd

from ..storage.base import AuditStore
from .analytics import calls_df, errors_df, kpis, runs_df, violations_df


def to_csv_bytes(df: pd.DataFrame) -> bytes:
    return df.to_csv(index=False).encode("utf-8")


def report_json_bytes(store: AuditStore, policy_version: str = "") -> bytes:
    v, c, e, r = violations_df(store), calls_df(store), errors_df(store), runs_df(store)
    for df in (c, v):
        for col in df.columns:
            if str(df[col].dtype).startswith("datetime"):
                df[col] = df[col].astype(str)
    doc: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "policy_version": policy_version or sorted(set(c["policy_version"])) if len(c) else [],
        "kpis": kpis(store),
        "runs": json.loads(r.to_json(orient="records")) if len(r) else [],
        "calls": json.loads(c.to_json(orient="records")),
        "violations": json.loads(v.to_json(orient="records")),
        "processing_errors": json.loads(e.to_json(orient="records")),
        "note": "Risk scores are heuristic triage values, not calibrated probabilities. Evidence for PII findings is redacted.",
    }
    return json.dumps(doc, indent=2, default=str).encode("utf-8")


def write_reports(store: AuditStore, out_dir: Path, policy_version: str = "") -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = {
        "violations_csv": out_dir / "violations.csv", "calls_csv": out_dir / "calls.csv",
        "errors_csv": out_dir / "processing_errors.csv", "report_json": out_dir / "audit_report.json",
    }
    paths["violations_csv"].write_bytes(to_csv_bytes(violations_df(store)))
    paths["calls_csv"].write_bytes(to_csv_bytes(calls_df(store)))
    paths["errors_csv"].write_bytes(to_csv_bytes(errors_df(store)))
    paths["report_json"].write_bytes(report_json_bytes(store, policy_version))
    return paths
