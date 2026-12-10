"""Streamlit SOC monitoring, chronological replay, and threat indicator export UI."""

import json
import sqlite3
import pandas as pd
import streamlit as st
from database.db import DB_DEFAULT_PATH, init_db
from profiler.classifier import classify_session_commands

st.set_page_config(page_title="HoneyNet-AI SOC Command Center", layout="wide")
init_db(DB_DEFAULT_PATH)

st.title("HoneyNet-AI — Autonomous Deception & Threat Profiling")

max_rows = st.sidebar.slider("Row Load Cap", min_value=10, max_value=500, value=100, step=10)
if st.sidebar.button("Retry / Refresh Telemetry"):
    st.rerun()

try:
    conn = sqlite3.connect(DB_DEFAULT_PATH)
    sessions_df = pd.read_sql_query(f"SELECT * FROM Sessions ORDER BY created_at DESC LIMIT {max_rows}", conn)
    alerts_df = pd.read_sql_query(f"SELECT * FROM Tripwire_Alerts ORDER BY recorded_at DESC LIMIT {max_rows}", conn)
    commands_df = pd.read_sql_query(f"SELECT * FROM Command_Events ORDER BY id DESC LIMIT {max_rows}", conn)
    conn.close()
except Exception as exc:
    st.error(f"Isolation / Telemetry Sync Error: {exc}")
    st.stop()

col1, col2, col3 = st.columns(3)
col1.metric("Captured Sessions", len(sessions_df))
col2.metric("High-Priority Tripwires", len(alerts_df))
col3.metric("Command Events", len(commands_df))

st.subheader("Live Session & Tripwire Feed")
if sessions_df.empty:
    st.info("No data available")
else:
    display_sessions = sessions_df.copy()
    cmd_counts = commands_df.groupby("session_id")["id"].count().to_dict() if not commands_df.empty else {}
    display_sessions["command_status"] = display_sessions["session_id"].map(
        lambda sid: f"{cmd_counts[sid]} Commands" if cmd_counts.get(sid, 0) > 0 else "No Commands Captured"
    )
    st.dataframe(display_sessions, width="stretch")

if not alerts_df.empty:
    st.subheader("Active Tripwire Alerts")
    st.dataframe(alerts_df, width="stretch")

st.subheader("Chronological Session Replay & Explainable Drivers")
if not sessions_df.empty:
    selected_sid = st.selectbox("Select Session ID", options=sessions_df["session_id"].tolist())
    sess_cmds = commands_df[commands_df["session_id"] == selected_sid].sort_values("id") if not commands_df.empty else pd.DataFrame()
    if sess_cmds.empty:
        st.warning("No Commands Captured for this session.")
    else:
        st.dataframe(sess_cmds[["id", "command_text", "output_text", "recorded_at"]], width="stretch")
        assessment = classify_session_commands(selected_sid, DB_DEFAULT_PATH)
        st.markdown(
            f"**Classification:** {assessment['classification']} | "
            f"**Operator:** {assessment['operator_profile']} | "
            f"**Confidence:** {assessment['confidence_score']} | "
            f"**Latency:** {assessment['latency_ms']} ms"
        )
        if assessment.get("top_drivers"):
            st.json(assessment["top_drivers"])

st.subheader("Threat Indicator Export")
export_payload = {
    "sessions": sessions_df.to_dict(orient="records"),
    "tripwire_alerts": alerts_df.to_dict(orient="records"),
    "commands": commands_df.to_dict(orient="records"),
}
if sessions_df.empty and alerts_df.empty and commands_df.empty:
    st.info("No data available")
else:
    st.download_button(
        label="Download Threat Indicators (JSON)",
        data=json.dumps(export_payload, indent=2),
        file_name="honeynet_threat_indicators.json",
        mime="application/json",
    )
