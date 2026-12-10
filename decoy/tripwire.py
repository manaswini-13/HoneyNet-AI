"""Tripwire canary file detection and high-priority alert persistence."""

from database.db import record_tripwire_alert

TRIPWIRE_FILES = {
    "/etc/shadow",
    "/root/.env",
    "/home/deploy/.env",
    "/home/deploy/aws_keys.txt",
    "/home/deploy/aws_credentials.csv",
    "/opt/backups/db_backup.sql",
}


def check_and_trigger_tripwire(session_id: str, file_path: str, command_text: str) -> bool:
    normalized = file_path.strip()
    if normalized in TRIPWIRE_FILES or any(normalized.endswith(name) for name in (".env", "aws_keys.txt", "aws_credentials.csv", "db_backup.sql", "shadow")):
        record_tripwire_alert(
            session_id=session_id,
            tripwire_target=normalized,
            severity="HIGH",
            command_text=command_text,
        )
        return True
    return False
