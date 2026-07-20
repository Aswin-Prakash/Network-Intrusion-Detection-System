"""SQLite persistence for normalized Suricata alerts."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY,
    timestamp TEXT NOT NULL,
    source_ip TEXT,
    source_port INTEGER,
    dest_ip TEXT,
    dest_port INTEGER,
    protocol TEXT,
    signature TEXT NOT NULL,
    signature_id INTEGER,
    category TEXT,
    severity INTEGER,
    flow_id TEXT,
    raw_event TEXT NOT NULL,
    UNIQUE(timestamp, flow_id, signature_id, source_ip, dest_ip)
);
CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_source ON alerts(source_ip);
"""


def connect(path: str) -> sqlite3.Connection:
    database = Path(path)
    database.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(database)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    return conn


def save_alert(conn: sqlite3.Connection, event: dict) -> bool:
    alert = event["alert"]
    cursor = conn.execute(
        """INSERT OR IGNORE INTO alerts
        (timestamp, source_ip, source_port, dest_ip, dest_port, protocol,
         signature, signature_id, category, severity, flow_id, raw_event)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            event.get("timestamp"), event.get("src_ip"), event.get("src_port"),
            event.get("dest_ip"), event.get("dest_port"), event.get("proto"),
            alert.get("signature", "Unknown alert"), alert.get("signature_id"),
            alert.get("category"), alert.get("severity"), str(event.get("flow_id", "")),
            json.dumps(event, sort_keys=True),
        ),
    )
    conn.commit()
    return cursor.rowcount == 1
