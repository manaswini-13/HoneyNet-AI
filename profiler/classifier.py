"""Sub-500ms session command profiler with top feature/command drivers."""

import json
import sqlite3
import time
from typing import Any, Dict, List

SUSPICIOUS_TOKENS = {
    "shadow": ("Credential Access", 0.35),
    ".env": ("Credential Access", 0.30),
    "aws_keys": ("Credential Access", 0.35),
    "aws_credentials": ("Credential Access", 0.35),
    "db_backup": ("Data Exfiltration / Reconnaissance", 0.30),
    "find": ("Reconnaissance", 0.15),
    "uname": ("Reconnaissance", 0.12),
    "whoami": ("Reconnaissance", 0.10),
    "ps": ("Discovery", 0.12),
}


def classify_session_commands(session_id: str, db_path: str = "honeynet.db") -> Dict[str, Any]:
    start = time.perf_counter()
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    rows = cur.execute(
        "SELECT command_text FROM Command_Events WHERE session_id = ? ORDER BY id ASC",
        (session_id,),
    ).fetchall()
    commands = [r[0] for r in rows]

    if not commands:
        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
        return {
            "session_id": session_id,
            "classification": "No Commands Captured",
            "operator_profile": "Unprofiled",
            "confidence_score": 0.0,
            "top_drivers": [],
            "latency_ms": elapsed_ms,
        }

    scored_drivers: List[Dict[str, Any]] = []
    total_score = 0.2
    primary_label = "Reconnaissance"

    for cmd in commands:
        cmd_score = 0.05
        matched_label = None
        for token, (label, weight) in SUSPICIOUS_TOKENS.items():
            if token in cmd.lower():
                cmd_score += weight
                matched_label = label
                primary_label = label
        total_score = min(0.99, total_score + cmd_score)
        scored_drivers.append({"command": cmd, "impact": round(cmd_score, 2), "signal": matched_label or "Shell Activity"})

    scored_drivers.sort(key=lambda item: item["impact"], reverse=True)
    top_drivers = scored_drivers[:3]
    operator_profile = "Automated Bot / Script" if (len(commands) >= 4 and total_score >= 0.65) else "Interactive / Probe Session"
    elapsed_ms = round((time.perf_counter() - start) * 1000, 2)

    result = {
        "session_id": session_id,
        "classification": primary_label,
        "operator_profile": operator_profile,
        "confidence_score": round(total_score, 2),
        "top_drivers": top_drivers,
        "latency_ms": elapsed_ms,
    }

    cur.execute(
        """
        INSERT INTO Threat_Assessments (session_id, classification, operator_profile, confidence_score, top_drivers_json, latency_ms)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            session_id,
            result["classification"],
            result["operator_profile"],
            result["confidence_score"],
            json.dumps(top_drivers),
            elapsed_ms,
        ),
    )
    conn.commit()
    conn.close()
    return result
