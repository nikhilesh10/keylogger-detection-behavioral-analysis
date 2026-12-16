import json
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

# Ensure root project directory is importable when launched via Streamlit
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from database.db_manager import DatabaseManager

st.set_page_config(
    page_title="Keylogger Behavioral Detection SOC",
    page_icon="🛡️",
    layout="wide",
)

db = DatabaseManager()

st.title("🛡️ Keylogger Detection & Behavioral Analysis SOC")
st.caption("Real-time behavioral telemetry correlation, YARA inspection, and MITRE ATT&CK triage")

# Refresh control
col_top1, col_top2 = st.columns([6, 1])
with col_top2:
    if st.button("🔄 Refresh Data", use_container_width=True):
        st.rerun()

# Load data from SQLite
all_alerts = db.get_alerts(limit=500)
with db.get_connection() as conn:
    events_df = pd.read_sql_query("SELECT * FROM events ORDER BY id DESC LIMIT 200", conn)
    procs_df = pd.read_sql_query("SELECT * FROM process_metadata ORDER BY last_seen DESC LIMIT 200", conn)
    allowlist_df = pd.read_sql_query("SELECT * FROM allowlist ORDER BY id DESC", conn)

alerts_df = pd.DataFrame(all_alerts)

# --- KPI SUMMARY METRICS ---
m1, m2, m3, m4, m5 = st.columns(5)
total_alerts = len(alerts_df)
open_alerts = len(alerts_df[alerts_df["status"] == "OPEN"]) if not alerts_df.empty else 0
high_crit = (
    len(alerts_df[alerts_df["severity"].isin(["HIGH", "CRITICAL"])])
    if not alerts_df.empty
    else 0
)
m1.metric("Total Alerts", total_alerts)
m2.metric("Open Alerts", open_alerts)
m3.metric("High / Critical", high_crit)
m4.metric("Tracked Processes", len(procs_df))
m5.metric("Allowlisted Hashes", len(allowlist_df))

st.divider()

# --- MAIN NAVIGATION TABS ---
tab_alerts, tab_telemetry, tab_processes, tab_allowlist = st.tabs(
    ["🚨 Alerts & Investigation", "📡 Live Telemetry Events", "⚙️ Process Metadata", "✅ Allowlist"]
)

with tab_alerts:
    if alerts_df.empty:
        st.info("No behavioral alerts recorded yet. Start `main.py` or run `tests/test_detection.py` to test detection.")
    else:
        f1, f2 = st.columns(2)
        with f1:
            sev_filter = st.multiselect(
                "Filter by Severity",
                options=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                default=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
            )
        with f2:
            status_filter = st.multiselect(
                "Filter by Status",
                options=["OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"],
                default=["OPEN", "INVESTIGATING"],
            )

        filtered_df = alerts_df[
            alerts_df["severity"].isin(sev_filter) & alerts_df["status"].isin(status_filter)
        ]

        display_cols = [
            "id",
            "timestamp",
            "severity",
            "risk_score",
            "process_name",
            "process_id",
            "mitre_techniques",
            "status",
        ]
        st.dataframe(filtered_df[display_cols], use_container_width=True, hide_index=True)

        if not filtered_df.empty:
            st.subheader("🔍 Alert Investigation & Triage")
            selected_id = st.selectbox(
                "Select Alert ID to inspect",
                options=filtered_df["id"].tolist(),
                format_func=lambda x: f"Alert #{x} — {filtered_df.loc[filtered_df['id'] == x, 'process_name'].values[0]} ({filtered_df.loc[filtered_df['id'] == x, 'severity'].values[0]})",
            )

            alert_row = filtered_df[filtered_df["id"] == selected_id].iloc[0]

            c1, c2 = st.columns(2)
            with c1:
                st.markdown(f"**Process Name:** `{alert_row['process_name']}` (PID: `{alert_row['process_id']}`)")
                st.markdown(f"**Executable Path:** `{alert_row['image_path'] or 'N/A'}`")
                st.markdown(f"**SHA-256:** `{alert_row['sha256'] or 'N/A'}`")
                st.markdown(f"**Risk Score:** `{alert_row['risk_score']} / 100` (**{alert_row['severity']}**)")
                st.markdown(f"**MITRE ATT&CK:** `{alert_row['mitre_techniques']}`")

                st.markdown("**Triggered Behavioral Indicators:**")
                try:
                    inds = json.loads(alert_row["indicators"])
                except Exception:
                    inds = [alert_row["indicators"]]
                for ind in inds:
                    st.markdown(f"- `{ind}`")

            with c2:
                st.markdown("**Recommended SOC Investigation Steps:**")
                st.info(alert_row["recommended_steps"] or "No playbook steps recorded.")

                new_status = st.selectbox(
                    "Update Alert Status",
                    options=["OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"],
                    index=["OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"].index(alert_row["status"]),
                )
                notes = st.text_area(
                    "Analyst Investigation Notes",
                    value=alert_row["analyst_notes"] or "",
                    placeholder="Document findings, parent process tree, or containment actions...",
                )

                b1, b2 = st.columns(2)
                with b1:
                    if st.button("💾 Save Triage Update", use_container_width=True):
                        db.update_alert_status(int(selected_id), new_status, notes)
                        st.success(f"Alert #{selected_id} updated to {new_status}.")
                        st.rerun()
                with b2:
                    if alert_row["sha256"]:
                        if st.button("✅ Allowlist Hash & Close", use_container_width=True):
                            db.add_to_allowlist(
                                alert_row["sha256"],
                                alert_row["process_name"],
                                notes or "Marked benign via SOC dashboard",
                            )
                            db.update_alert_status(
                                int(selected_id),
                                "FALSE_POSITIVE",
                                notes or "Hash added to allowlist",
                            )
                            st.success("SHA-256 added to allowlist and alert closed as FALSE_POSITIVE.")
                            st.rerun()

with tab_telemetry:
    st.subheader("Recent System & File Telemetry (Last 200 Events)")
    if events_df.empty:
        st.info("No raw telemetry events recorded yet.")
    else:
        st.dataframe(events_df, use_container_width=True, hide_index=True)

with tab_processes:
    st.subheader("Inspected Process Metadata & DLL Capabilities")
    if procs_df.empty:
        st.info("No process snapshots recorded yet.")
    else:
        st.dataframe(procs_df, use_container_width=True, hide_index=True)

with tab_allowlist:
    st.subheader("Allowlisted File Hashes (False-Positive Suppression)")
    if allowlist_df.empty:
        st.info("No hashes allowlisted yet.")
    else:
        st.dataframe(allowlist_df, use_container_width=True, hide_index=True)