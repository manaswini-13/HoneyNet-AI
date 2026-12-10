"""SQLite schema initialization, telemetry recording, and rolling log retention."""

import sqlite3
from datetime import datetime, timezone
from typing import Optional

DB_DEFAULT_PATH = "honeynet.db"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def get_connection(db_path: str = DB_DEFAULT_PATH) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: str = DB_DEFAULT_PATH) -> None:
    conn = get_connection(db_path)
    cur = conn.cursor()
    cur.executescript(
        """
        CREATE TABLE IF NOT EXISTS Sessions (
            session_id TEXT PRIMARY KEY,
            listening_port INTEGER NOT NULL,
            banner TEXT,
            status TEXT NOT NULL DEFAULT 'active',
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS Auth_Attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT NOT NULL,
            username TEXT,
            password TEXT,
            source_ip TEXT,
            auth_method TEXT,
            success INTEGER NOT NULL DEFAULT 0,
            recorded_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS Command_Events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT NOT NULL,
            command_text TEXT NOT NULL,
            output_text TEXT,
            recorded_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS Tripwire_Alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT NOT NULL,
            tripwire_target TEXT NOT NULL,
            severity TEXT NOT NULL DEFAULT 'HIGH',
            command_text TEXT,
            acknowledged INTEGER NOT NULL DEFAULT 0,
            recorded_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS Threat_Assessments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT NOT NULL,
            classification TEXT NOT NULL,
            operator_profile TEXT,
            confidence_score REAL NOT NULL DEFAULT 0.0,
            top_drivers_json TEXT,
            latency_ms REAL,
            assessed_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS Threat_Exports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            export_format TEXT NOT NULL,
            record_count INTEGER NOT NULL DEFAULT 0,
            exported_at TEXT NOT NULL
        );
        """
    )
    conn.commit()
    conn.close()


def record_session(session_id: str, listening_port: int, banner: str = "", status: str = "active", db_path: str = DB_DEFAULT_PATH) -> None:
    init_db(db_path)
    conn = get_connection(db_path)
    conn.execute(
        "INSERT OR REPLACE INTO Sessions (session_id, listening_port, banner, status, created_at) VALUES (?, ?, ?, ?, ?)",
        (session_id, listening_port, banner, status, _utc_now()),
    )
    conn.commit()
    conn.close()


def record_auth_attempt(session_id: str, username: str, password: str, source_ip: str = "", auth_method: str = "password", success: bool = True, db_path: str = DB_DEFAULT_PATH) -> None:
    init_db(db_path)
    conn = get_connection(db_path)
    conn.execute(
        "INSERT INTO Auth_Attempts (session_id, username, password, source_ip, auth_method, success, recorded_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (session_id, username, password, source_ip, auth_method, int(success), _utc_now()),
    )
    conn.commit()
    conn.close()


def record_command(session_id: str, command_text: str, output_text: str = "", db_path: str = DB_DEFAULT_PATH) -> None:
    init_db(db_path)
    conn = get_connection(db_path)
    conn.execute(
        "INSERT INTO Command_Events (session_id, command_text, output_text, recorded_at) VALUES (?, ?, ?, ?)",
        (session_id, command_text, output_text, _utc_now()),
    )
    conn.commit()
    conn.close()


def record_tripwire_alert(session_id: str, tripwire_target: str, severity: str = "HIGH", command_text: Optional[str] = None, db_path: str = DB_DEFAULT_PATH) -> None:
    init_db(db_path)
    conn = get_connection(db_path)
    conn.execute(
        "INSERT INTO Tripwire_Alerts (session_id, tripwire_target, severity, command_text, acknowledged, recorded_at) VALUES (?, ?, ?, ?, 0, ?)",
        (session_id, tripwire_target, severity, command_text, _utc_now()),
    )
    conn.commit()
    conn.close()


def apply_retention_limit(keep_latest_sessions: int = 50, db_path: str = DB_DEFAULT_PATH) -> int:
    init_db(db_path)
    conn = get_connection(db_path)
    cur = conn.cursor()
    stale_ids = [
        r[0]
        for r in cur.execute(
            "SELECT session_id FROM Sessions ORDER BY created_at DESC LIMIT -1 OFFSET ?",
            (keep_latest_sessions,),
        ).fetchall()
    ]
    for sid in stale_ids:
        for tbl in ("Auth_Attempts", "Command_Events", "Tripwire_Alerts", "Threat_Assessments", "Sessions"):
            cur.execute(f"DELETE FROM {tbl} WHERE session_id = ?", (sid,))
    conn.commit()
    conn.close()
    return len(stale_ids)
