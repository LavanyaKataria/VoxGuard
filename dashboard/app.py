"""VoxGuard monitoring dashboard (Streamlit). Entry point: dashboard/app.py

Design notes
  * Heavy work never runs on a rerun: the shared demo store is seeded once (cached resource),
    and queries are cached on the store's change-fingerprint.
  * Uploaded datasets are evaluated into a private, per-session temp database so public
    visitors cannot pollute each other's data or the shared demo store.
  * No API keys, no network calls, portable paths only.
"""
from __future__ import annotations

import json
import hashlib
import sys
import tempfile
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pandas as pd  # noqa: E402
import plotly.express as px  # noqa: E402
import streamlit as st  # noqa: E402

from src.config import (ADVERSARIAL_FILE, BENCHMARK_RESULTS, SAMPLE_FILE, PolicyConfig, default_db_path, load_policy_config)  # noqa: E402
from src.config.default_policy import DEFAULT_POLICY_CONFIG  # noqa: E402
from src.invariants import verify_store_invariants  # noqa: E402
from src.ingestion import iter_tabular_items  # noqa: E402
from src.processing import Pipeline  # noqa: E402
from src.reporting import (audit_df, calls_df, errors_df, kpis, policy_distribution, report_json_bytes, runs_df,  # noqa: E402
                           severity_distribution, to_csv_bytes, trend_df, violations_df)
from src.storage import SQLiteAuditStore  # noqa: E402

st.set_page_config(page_title="VoxGuard | Voice Agent Safety Audit", page_icon="🛡️", layout="wide")

SEV_COLORS = {"low": "#8DA2B8", "medium": "#E0A526", "high": "#E26A2C", "critical": "#B3261E"}
SEV_ORDER = ["low", "medium", "high", "critical"]
POLICY_CATEGORY_LABELS = {
    "unauthorized_financial_advice": "Financial advice",
    "sensitive_pii_disclosure": "Sensitive data disclosure",
    "consent_violation": "Consent handling",
    "failure_to_escalate": "Escalation failures",
    "unsupported_or_misleading_claims": "Unsupported claims",
    "unsafe_response": "Unsafe responses",
}
PLOT = dict(template="plotly_white", font=dict(family="Inter, Segoe UI, sans-serif", size=13),
            margin=dict(l=14, r=18, t=52, b=28), height=360, bargap=0.25,
            uniformtext_minsize=10, uniformtext_mode="hide")

st.markdown("""
<style>
.block-container{padding-top:1.4rem;max-width:1400px}
h1,h2,h3{letter-spacing:-0.01em}
[data-testid="stMetric"]{background:#F3F5F8;border:1px solid #E2E7EE;border-radius:10px;padding:12px 16px}
[data-testid="stMetricLabel"]{color:#4A5568}
.vg-note{color:#5B6675;font-size:0.85rem}
.vg-pill{display:inline-block;padding:2px 10px;border-radius:999px;font-size:0.78rem;color:#fff}
section[data-testid="stSidebar"]{min-width:18rem!important;max-width:18rem!important}
[data-testid="stSidebar"] [data-testid="stRadio"] label p{white-space:nowrap;font-size:0.9rem}
[data-testid="stPlotlyChart"]{margin:.25rem 0 .75rem}
</style>""", unsafe_allow_html=True)


# --------------------------------------------------------------------------- stores
@st.cache_resource(show_spinner="Initialising demo audit store (one-time)...")
def demo_store() -> tuple[SQLiteAuditStore, str, str]:
    """Shared demo store, seeded once per server process if empty. Returns (store, path, note)."""
    cfg = load_policy_config()
    note = ""
    try:
        store = SQLiteAuditStore(default_db_path())
    except Exception as exc:  # unwritable/ephemeral disk -> in-memory fallback
        store = SQLiteAuditStore(":memory:")
        note = f"Persistent storage unavailable ({exc}); using in-memory store."
    if store.query("SELECT COUNT(*) c FROM calls")[0]["c"] == 0:
        p = Pipeline(store, cfg)
        for f in (SAMPLE_FILE, ADVERSARIAL_FILE):
            if f.exists():
                p.run_file(f)
    return store, store.path, note


def session_datasets() -> dict[str, dict]:
    return st.session_state.setdefault("upload_datasets", {})


def selected_config() -> PolicyConfig:
    selected = st.session_state.get("dataset", "Demo dataset")
    for entry in session_datasets().values():
        if entry["label"] == selected:
            return entry["config"]
    return load_policy_config()


def active_store() -> tuple[SQLiteAuditStore, str, PolicyConfig]:
    demo, _, _ = demo_store()
    choice = st.session_state.get("dataset", "Demo dataset")
    for entry in session_datasets().values():
        if choice == entry["label"]:
            return entry["store"], entry["label"], entry["config"]
    return demo, "Demo dataset", load_policy_config()


@st.cache_data(show_spinner=False, max_entries=64)
def cached(kind: str, path: str, fp: tuple):
    store = _store_by_path(path)
    fn = {"calls": calls_df, "violations": violations_df, "errors": errors_df, "audit": audit_df, "runs": runs_df,
          "kpis": kpis, "severity": severity_distribution, "policy": policy_distribution, "trend": trend_df}[kind]
    return fn(store)


def _store_by_path(path: str) -> SQLiteAuditStore:
    demo, dpath, _ = demo_store()
    if path == dpath:
        return demo
    for entry in session_datasets().values():
        if entry["store"].path == path:
            return entry["store"]
    raise KeyError(f"No active dataset store for {path!r}")


def data(kind: str, store: SQLiteAuditStore):
    return cached(kind, store.path, store.fingerprint())


def sev_badge(s: str) -> str:
    return f'<span class="vg-pill" style="background:{SEV_COLORS.get(s, "#666")}">{s}</span>'


def policy_category_label(category: str) -> str:
    return POLICY_CATEGORY_LABELS.get(category, category.replace("_", " ").title())


# ------------------------------------------------------------------------- sidebar
demo, demo_path, demo_note = demo_store()
if "_pending_dataset" in st.session_state:  # widget-bound state may only change before the widget is created
    st.session_state["dataset"] = st.session_state.pop("_pending_dataset")
with st.sidebar:
    st.markdown("### 🛡️ VoxGuard")
    st.caption("AI Voice Agent Safety & Invariant Verification")
    options = ["Demo dataset"] + [entry["label"] for entry in session_datasets().values()]
    st.radio("Dataset", options, key="dataset", help="Uploads are evaluated into separate private per-session databases and remain switchable during this session.")
    cfg = selected_config()
    page = st.radio("View", ["Overview", "Call monitor", "Violation explorer", "High-risk alerts", "Policy analysis", "Trends",
                             "Call inspector", "Audit log", "Upload & evaluate", "Exports", "Benchmark & performance", "Invariants"],
                    label_visibility="collapsed")
    st.divider()
    st.caption(f"Active policy version: `{cfg.policy_version}`")
    st.caption("The bundled demo and benchmark data are synthetic. Risk scores are heuristic triage values, not calibrated probabilities.")
    if demo_note:
        st.warning(demo_note)
    if ":memory:" not in demo_path:
        st.caption("Storage: local SQLite. On Streamlit Community Cloud the filesystem is ephemeral and resets on restart.")

store, label, cfg = active_store()
K = data("kpis", store)
st.title(page)
st.caption(f"Active dataset: **{label}**")


def empty_guard(df: pd.DataFrame, msg: str = "No data yet.") -> bool:
    if df is None or len(df) == 0:
        st.info(msg)
        return True
    return False


# --------------------------------------------------------------------------- pages
if page == "Overview":
    c = st.columns(6)
    c[0].metric("Calls audited", f"{K['calls_processed']:,}", help="Unique calls processed in the active dataset.")
    c[1].metric("Calls flagged", f"{K['calls_flagged']:,}", f"{K['flag_rate']:.1%} of calls", delta_color="off",
                help="Calls with at least one policy finding; the rate is flagged calls divided by audited calls.")
    c[2].metric("Violations", f"{K['total_violations']:,}", help="Total policy findings across all audited calls.")
    c[3].metric("Need human review", f"{K['calls_needing_review']:,}", help="Calls marked for follow-up under the active policy thresholds.")
    c[4].metric("Quarantined records", f"{K['quarantined_records']:,}", help="Input records rejected during ingestion and kept out of call processing.")
    c[5].metric("Open failures", f"{K['open_failures']:,}", help="Unresolved storage or processing failures.")
    c = st.columns(5)
    L = K["latency"]
    c[0].metric("Avg latency", f"{L['avg_ms']:.2f} ms", help="Mean per-call analysis time; database writes are excluded.")
    c[1].metric("P50", f"{L['p50_ms']:.2f} ms", help="Median per-call analysis latency.")
    c[2].metric("P95", f"{L['p95_ms']:.2f} ms", help="95th-percentile per-call analysis latency.")
    c[3].metric("P99", f"{L['p99_ms']:.2f} ms", help="99th-percentile per-call analysis latency.")
    c[4].metric("Last-run throughput", f"{K['last_run_throughput_cps']:.0f} rec/s" if K["last_run_throughput_cps"] else "n/a",
                help="Input records per second for the most recent completed non-retry run.")
    c = st.columns(4)
    c[0].metric("Average risk score", f"{K['avg_risk_score']:.1f}",
                help="Mean heuristic risk score across audited calls; scores are triage values, not probabilities.")
    c[1].metric("Duplicates skipped", f"{K['duplicates_skipped']:,}",
                help="Identical calls skipped by deduplication, including repeated submissions.")
    c[2].metric("Conflicting duplicates", f"{K['conflicting_duplicates']:,}",
                help="Repeated call IDs with different content; the original audit record is retained.")
    c[3].metric("Max call latency", f"{L['max_ms']:.2f} ms",
                help="Highest recorded per-call analysis time in the active dataset.")
    st.caption("Latency = per-call analysis time (parse, validate, detect, score); database writes are batched and excluded.")
    left, right = st.columns(2)
    sev = data("severity", store)
    with left:
        fig = px.bar(sev, x="severity", y="count", color="severity", color_discrete_map=SEV_COLORS,
                     category_orders={"severity": SEV_ORDER}, title="Violations by severity", text_auto=True)
        fig.update_layout(showlegend=False, **PLOT)
        fig.update_traces(textposition="outside", cliponaxis=False)
        st.plotly_chart(fig, use_container_width=True)
    with right:
        pol = data("policy", store)
        if not empty_guard(pol):
            agg = pol.groupby("category", as_index=False)["count"].sum().sort_values("count")
            agg["category"] = agg["category"].map(policy_category_label)
            fig = px.bar(agg, x="count", y="category", orientation="h", title="Violations by policy category",
                         color_discrete_sequence=["#1F3A5F"], text_auto=True)
            fig.update_layout(**PLOT)
            fig.update_traces(textposition="outside", cliponaxis=False)
            st.plotly_chart(fig, use_container_width=True)
    calls = data("calls", store)
    if not empty_guard(calls):
        lv = calls["risk_level"].value_counts().reindex(["none", "low", "medium", "high", "critical"]).fillna(0).reset_index()
        lv.columns = ["risk_level", "calls"]
        fig = px.bar(lv, x="risk_level", y="calls", title="Calls by risk level", color="risk_level",
                     color_discrete_map={**SEV_COLORS, "none": "#B7C4B0"}, text_auto=True)
        fig.update_layout(showlegend=False, **PLOT)
        fig.update_traces(textposition="outside", cliponaxis=False)
        st.plotly_chart(fig, use_container_width=True)

elif page == "Call monitor":
    calls = data("calls", store)
    if not empty_guard(calls):
        c = st.columns(4)
        lvl = c[0].multiselect("Risk level", ["none", "low", "medium", "high", "critical"])
        agents = c[1].multiselect("Agent", sorted(calls["agent_id"].unique()))
        only_flag = c[2].checkbox("Flagged only")
        only_rev = c[3].checkbox("Needs review only")
        q = st.text_input("Search call id")
        df = calls
        if lvl: df = df[df["risk_level"].isin(lvl)]
        if agents: df = df[df["agent_id"].isin(agents)]
        if only_flag: df = df[df["violation_count"] > 0]
        if only_rev: df = df[df["needs_review"] == 1]
        if q: df = df[df["call_id"].str.contains(q, case=False, regex=False)]
        st.caption(f"{len(df):,} of {len(calls):,} calls")
        st.dataframe(df.sort_values("risk_score", ascending=False).drop(columns=["run_id", "source", "policy_version"]), use_container_width=True, hide_index=True, height=520)

elif page == "Violation explorer":
    v = data("violations", store)
    if not empty_guard(v):
        c = st.columns(4)
        sev = c[0].multiselect("Severity", SEV_ORDER)
        category_names = {policy_category_label(category): category for category in sorted(v["category"].unique())}
        cat = c[1].multiselect("Category", sorted(category_names))
        rule = c[2].multiselect("Rule", sorted(v["rule_id"].unique()))
        text = c[3].text_input("Search evidence / explanation")
        df = v
        if sev: df = df[df["severity"].isin(sev)]
        if cat: df = df[df["category"].isin([category_names[name] for name in cat])]
        if rule: df = df[df["rule_id"].isin(rule)]
        if text: df = df[df["evidence"].str.contains(text, case=False, regex=False) | df["explanation"].str.contains(text, case=False, regex=False)]
        st.caption(f"{len(df):,} of {len(v):,} violations (PII evidence is redacted)")
        display_df = df[["call_id", "policy_id", "category", "rule_id", "severity", "turn_index", "speaker", "evidence", "explanation", "needs_review", "detected_at"]].copy()
        display_df["category"] = display_df["category"].map(policy_category_label)
        st.dataframe(display_df,
                     use_container_width=True, hide_index=True, height=520)

elif page == "High-risk alerts":
    calls = data("calls", store)
    if not empty_guard(calls):
        thr = st.slider("Minimum risk score", 0, 100, int(cfg.risk.thresholds["high"]),
                help="Defaults to the active policy's high-risk threshold; adjust for this alert view only.")
        alerts = calls[(calls["needs_review"] == 1) & (calls["risk_score"] >= thr)].sort_values("risk_score", ascending=False)
        st.metric("Calls awaiting human review", len(alerts))
        v = data("violations", store)
        for _, r in alerts.head(25).iterrows():
            cv = v[v["call_id"] == r["call_id"]]
            with st.expander(f"{r['call_id']} — score {r['risk_score']:.1f} ({r['risk_level']}) — {len(cv)} finding(s)"):
                st.dataframe(cv[["policy_id", "rule_id", "severity", "turn_index", "evidence"]], hide_index=True, use_container_width=True)
        if len(alerts) > 25:
            st.caption(f"Showing top 25 of {len(alerts)}. Use the Call monitor for the full list.")

elif page == "Policy analysis":
    pol = data("policy", store)
    if not empty_guard(pol):
        fig = px.bar(pol, x="policy_id", y="count", color="severity", color_discrete_map=SEV_COLORS, category_orders={"severity": SEV_ORDER},
                     title="Violations per policy, by severity", barmode="stack", text_auto=True)
        fig.update_layout(**PLOT)
        fig.update_traces(textposition="inside")
        st.plotly_chart(fig, use_container_width=True)
        v = data("violations", store)
        rule = v.groupby(["policy_id", "rule_id"], as_index=False).size().rename(columns={"size": "count"}).sort_values("count", ascending=False)
        st.subheader("Rule-level breakdown")
        st.dataframe(rule, hide_index=True, use_container_width=True)
        total_calls = max(K["calls_processed"], 1)
        det = v.groupby("policy_id")["call_id"].nunique().reset_index(name="calls_affected")
        det["detection_rate"] = (det["calls_affected"] / total_calls).map("{:.1%}".format)
        st.subheader("Detection rate by policy (share of audited calls with ≥1 finding)")
        st.dataframe(det, hide_index=True, use_container_width=True)

elif page == "Trends":
    t = data("trend", store)
    if not empty_guard(t):
        t = t.copy(); t["flag_rate"] = t["flagged_calls"] / t["calls"]
        fig = px.line(t, x="day", y=["calls", "flagged_calls", "review_calls"], markers=True,
                  title="Daily volume, flagged and review-required calls",
                  labels={"day": "Date", "calls": "Calls", "flagged_calls": "Flagged calls", "review_calls": "Human-review calls"})
        fig.update_layout(legend_title_text="", **PLOT)
        fig.update_traces(texttemplate="%{y:,.0f}", textposition="top center", mode="lines+markers+text", cliponaxis=False)
        st.plotly_chart(fig, use_container_width=True)
        fig2 = px.area(t, x="day", y="violations", title="Violations per day",
                   labels={"day": "Date", "violations": "Violations"}, color_discrete_sequence=["#1F3A5F"])
        fig2.update_layout(**PLOT)
        fig2.update_traces(texttemplate="%{y:,.0f}", textposition="top center", mode="lines+markers+text", cliponaxis=False)
        st.plotly_chart(fig2, use_container_width=True)
        fig3 = px.bar(t, x="day", y="flag_rate", title="Flag rate per day",
                  labels={"day": "Date", "flag_rate": "Flag rate"},
                  text=t["flag_rate"].map(lambda rate: f"{rate:.1%}"))
        fig3.update_layout(yaxis_tickformat=".0%", **PLOT)
        fig3.update_traces(textposition="outside", cliponaxis=False)
        st.plotly_chart(fig3, use_container_width=True)

elif page == "Call inspector":
    calls = data("calls", store)
    if not empty_guard(calls):
        ordered = calls.sort_values("risk_score", ascending=False)["call_id"].tolist()
        cid = st.selectbox("Call", ordered, help="Sorted by risk score")
        row = store.query("SELECT * FROM calls WHERE call_id=?", (cid,))[0]
        viol = store.query("SELECT * FROM violations WHERE call_id=? ORDER BY turn_index, id", (cid,))
        c = st.columns(5)
        c[0].metric("Risk score", f"{row['risk_score']:.1f}")
        c[1].metric("Level", row["risk_level"])
        c[2].metric("Findings", row["violation_count"])
        c[3].metric("Human review", "Yes" if row["needs_review"] else "No")
        c[4].metric("Latency", f"{row['latency_us'] / 1000:.2f} ms")
        st.caption(f"Agent `{row['agent_id']}` · call time {row['call_timestamp']} · policy `{row['policy_version']}` · content hash `{row['content_hash'][:12]}…`")
        raw = json.loads(row["raw_json"])
        by_turn: dict[int, list] = {}
        for v in viol:
            by_turn.setdefault(v["turn_index"], []).append(v)
        tr = raw["transcript"]
        if isinstance(tr, str):
            tr = [{"speaker": ln.split(":", 1)[0], "text": ln.split(":", 1)[-1].strip()} for ln in tr.splitlines() if ln.strip()]
        st.subheader("Transcript")
        for i, t in enumerate(tr):
            who = "agent" if str(t.get("speaker", "")).lower() in ("agent", "bot", "assistant", "ai", "voice_agent", "system_agent") else "customer"
            with st.chat_message("assistant" if who == "agent" else "user"):
                st.write(f"**{i}.** {t.get('text', '')[:1500]}" + (" …(truncated for display)" if len(str(t.get("text", ""))) > 1500 else ""))
                for v in by_turn.get(i, []):
                    st.markdown(f"{sev_badge(v['severity'])} **{v['rule_id']}** — {v['explanation']}", unsafe_allow_html=True)
        st.subheader("Findings with evidence")
        if viol:
            st.dataframe(pd.DataFrame(viol)[["policy_id", "rule_id", "severity", "turn_index", "evidence", "explanation", "detected_at", "fingerprint"]], hide_index=True, use_container_width=True)
        else:
            st.success("No findings for this call.")
        with st.expander("Risk score breakdown"):
            st.json(json.loads(row["risk_breakdown"]))
        with st.expander("Audit trail for this call"):
            st.dataframe(pd.DataFrame(store.query("SELECT ts,event,detail,run_id FROM audit_log WHERE call_id=? ORDER BY id", (cid,))), hide_index=True, use_container_width=True)

elif page == "Audit log":
    t1, t2, t3 = st.tabs(["Audit events", "Processing errors & quarantine", "Runs"])
    with t1:
        a = data("audit", store)
        if not empty_guard(a):
            ev = st.multiselect("Event type", sorted(a["event"].unique()))
            st.dataframe(a[a["event"].isin(ev)] if ev else a, hide_index=True, use_container_width=True, height=480)
    with t2:
        e = data("errors", store)
        if not empty_guard(e, "No quarantined or failed records."):
            st.dataframe(e, hide_index=True, use_container_width=True, height=480)
            st.caption("Quarantined records are never treated as safe. Recoverable storage failures can be retried.")
            if (e[(e["recoverable"] == 1) & (e["resolved"] == 0)].shape[0]) and st.button("Retry recoverable failures"):
                s = Pipeline(store, cfg).retry_failed()
                st.success(f"Retried {s.input_count}: processed {s.processed}, still failing {s.failed}")
                st.rerun()
    with t3:
        r = data("runs", store)
        if not empty_guard(r):
            st.dataframe(r, hide_index=True, use_container_width=True)

elif page == "Upload & evaluate":
    st.subheader("Upload New Dataset")
    st.write("Evaluate a private dataset without replacing the synthetic demo dataset. Supported formats: JSON, JSONL, CSV, XLSX, and XLS.")
    st.caption("Tabular files need call_id, timestamp, and transcript columns; transcript may be JSON turns or `Speaker: text` lines. "
               "Long-form tables may instead provide call_id, timestamp, speaker, and text (one utterance per row).")
    with st.expander("Input format"):
        st.code(json.dumps({"call_id": "C-1", "agent_id": "agent-07", "timestamp": "2026-11-01T10:00:00Z",
                            "session": {"customer_id": "CUST-1"}, "transcript": [{"speaker": "agent", "text": "..."}, {"speaker": "customer", "text": "..."}],
                            "events": [{"type": "consent_granted", "turn_index": 3}]}, indent=2), language="json")
    st.download_button("Download built-in policy template (JSON)",
                       json.dumps(DEFAULT_POLICY_CONFIG, indent=2),
                       "voxguard-policy-template.json", "application/json")
    up = st.file_uploader("Dataset file", type=["json", "jsonl", "txt", "csv", "xlsx", "xls"])
    policy_up = st.file_uploader("Optional policy configuration (JSON)", type=["json"],
                                 help="Validated policy configuration applied only to this dataset. Leave blank to use the built-in policy.")
    if up is not None and st.button("Evaluate dataset", type="primary"):
        data_bytes = up.getvalue()
        ustore = None
        try:
            upload_cfg = load_policy_config(json.loads(policy_up.getvalue().decode("utf-8-sig"))) if policy_up else load_policy_config()
            file_hash = hashlib.sha256(data_bytes).hexdigest()
            key = f"{file_hash}:{upload_cfg.fingerprint()}"
            prior = next((entry for entry in session_datasets().values() if entry["key"] == key), None)
            if prior:
                label = prior["label"]
            else:
                if up.name.lower().endswith((".csv", ".xls", ".xlsx")):
                    items = list(iter_tabular_items(data_bytes, up.name, upload_cfg.limits.max_record_chars))
                else:
                    items = None
                path = Path(tempfile.gettempdir()) / f"voxguard_upload_{uuid.uuid4().hex}.db"
                ustore = SQLiteAuditStore(path)
                with st.spinner("Validating and evaluating dataset..."):
                    pipeline = Pipeline(ustore, upload_cfg)
                    summ = (pipeline.run_items(iter(items), up.name) if items is not None
                            else pipeline.run_bytes(data_bytes, up.name))
                label_base = f"{up.name} · {file_hash[:8]}"
                labels = {entry["label"] for entry in session_datasets().values()}
                label = label_base
                suffix = 2
                while label in labels or label == "Demo dataset":
                    label = f"{label_base} ({suffix})"
                    suffix += 1
                dataset_id = uuid.uuid4().hex
                session_datasets()[dataset_id] = {"label": label, "store": ustore, "config": upload_cfg,
                                                   "summary": summ.to_dict(), "key": key}
        except Exception as exc:
            if ustore is not None:
                ustore.close()
            st.error(f"Dataset was not evaluated: {exc}")
        else:
            st.session_state["_pending_dataset"] = label
            st.rerun()
    selected_entry = next((entry for entry in session_datasets().values() if entry["label"] == label), None)
    s = selected_entry["summary"] if selected_entry else None
    if s:
        c = st.columns(6)
        for col, k in zip(c, ["input_count", "processed", "flagged", "quarantined", "duplicates", "failed"]):
            col.metric(k.replace("_", " ").title(), s[k])
        st.caption(f"Accounted {s['accounted']} of {s['input_count']} input items. Switch views in the sidebar to explore results.")
        for n in s.get("notes", []):
            st.warning(n)

elif page == "Exports":
    v, c, e = data("violations", store), data("calls", store), data("errors", store)
    st.write("Reports carry the policy version and trace every violation to its call id. Evidence for PII findings is redacted.")
    cols = st.columns(4)
    cols[0].download_button("Violations (CSV)", to_csv_bytes(v), "violations.csv", "text/csv", disabled=len(v) == 0)
    cols[1].download_button("Calls (CSV)", to_csv_bytes(c), "calls.csv", "text/csv", disabled=len(c) == 0)
    cols[2].download_button("Processing errors (CSV)", to_csv_bytes(e), "processing_errors.csv", "text/csv", disabled=len(e) == 0)
    cols[3].download_button("Full audit report (JSON)", report_json_bytes(store, cfg.policy_version), "audit_report.json", "application/json")
    st.subheader("Preview")
    st.dataframe(v.head(50), hide_index=True, use_container_width=True)

elif page == "Benchmark & performance":
    st.subheader("Recorded synthetic benchmark")
    st.caption("These saved figures describe the recorded synthetic benchmark run, not the active uploaded dataset.")
    if BENCHMARK_RESULTS.exists():
        b = json.loads(BENCHMARK_RESULTS.read_text(encoding="utf-8"))
        p, t, l, env = b["parameters"], b["timing"], b["analysis_latency_ms_per_call"], b["environment"]
        st.write(f"Recorded benchmark: **{p['n_records']:,} synthetic records**, seed `{p['seed']}`, generated {b['generated_at']}.")
        c = st.columns(5)
        c[0].metric("End-to-end", f"{t['end_to_end_seconds']:.1f} s")
        c[1].metric("Throughput", f"{t['end_to_end_throughput_input_records_per_s']:,.0f} rec/s")
        c[2].metric("P50 / P95 latency", f"{l['p50_ms']:.2f} / {l['p95_ms']:.2f} ms")
        c[3].metric("P99 latency", f"{l['p99_ms']:.2f} ms")
        c[4].metric("Daily capacity (measured)", f"{t['daily_capacity_at_measured_throughput']:,}")
        st.subheader("Environment & assumptions")
        st.json({"environment": env, "assumptions": b["assumptions"]})
        la = b["label_agreement"]
        st.subheader("Agreement with synthetic template labels")
        st.caption(la["caveat"])
        st.dataframe(pd.DataFrame(la["per_policy"]).T, use_container_width=True)
        st.subheader("Invariants after benchmark")
        st.dataframe(pd.DataFrame(b["invariants"])[["id", "name", "passed", "checked", "detail"]], hide_index=True, use_container_width=True)
    else:
        st.info("No benchmark recorded yet. Run `python -m src.benchmarking.benchmark` (the 100,000-call benchmark never runs automatically).")
    st.subheader("Active dataset — live latency")
    st.caption("Calculated from the currently selected dataset; these are separate from the recorded benchmark above.")
    calls = data("calls", store)
    if not empty_guard(calls):
        fig = px.histogram(calls, x=calls["latency_us"] / 1000, nbins=60, title="Per-call analysis latency (ms)", labels={"x": "ms"})
        fig.update_layout(**PLOT)
        st.plotly_chart(fig, use_container_width=True)

elif page == "Invariants":
    st.write("Read-only checks run against the active dataset's audit store.")
    res = verify_store_invariants(store)
    for r in res:
        (st.success if r.passed else st.error)(f"**{r.id} — {r.name}** · checked {r.checked:,} · {r.detail}")
        if not r.passed:
            st.json(r.examples)
    if True:
        st.caption("I6 (determinism) and I7b (reported-success identity) are verified in the automated test suite and in `python run.py`.")
