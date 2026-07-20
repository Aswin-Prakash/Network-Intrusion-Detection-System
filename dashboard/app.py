"""Optional Streamlit visualization for saved IDS alerts."""
from pathlib import Path
import sqlite3

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
DB_PATH = ROOT / "data" / "ids.db"
st.set_page_config(page_title="IDS Dashboard", page_icon="🛡️", layout="wide")
st.title("🛡️ Network IDS Dashboard")

if not DB_PATH.exists():
    st.info("No alert database yet. Start `py -m ids.monitor` and generate a Suricata alert.")
    st.stop()

with sqlite3.connect(DB_PATH) as conn:
    alerts = pd.read_sql_query("SELECT * FROM alerts ORDER BY timestamp DESC", conn)
if alerts.empty:
    st.info("The monitor is running, but no alerts have been saved yet.")
    st.stop()

alerts["timestamp"] = pd.to_datetime(alerts["timestamp"], errors="coerce", utc=True)
first, second, third = st.columns(3)
first.metric("Total alerts", len(alerts))
second.metric("High severity (1–2)", int((alerts["severity"] <= 2).sum()))
third.metric("Unique source IPs", alerts["source_ip"].nunique())

left, right = st.columns(2)
with left:
    st.subheader("Alerts over time")
    st.line_chart(alerts.set_index("timestamp").resample("1min").size())
with right:
    st.subheader("Severity distribution")
    st.bar_chart(alerts["severity"].value_counts().sort_index())

st.subheader("Most active source addresses")
st.bar_chart(alerts["source_ip"].value_counts().head(10))
st.subheader("Recent detections")
st.dataframe(alerts[["timestamp", "source_ip", "dest_ip", "protocol", "signature", "category", "severity"]], use_container_width=True, hide_index=True)
