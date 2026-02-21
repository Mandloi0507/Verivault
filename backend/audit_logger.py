"""
Audit Logger module for Secure KYC System.
Logs every search, registration, and authentication attempt for compliance.
Includes automatic log rotation: archives oldest records when active logs exceed threshold.
"""

import sqlite3
from backend.config import DB_PATH

AUDIT_LOG_MAX = 5          # Max records in active audit_logs before rotation
AUDIT_ROTATE_COUNT = 5     # Move oldest 5 records to archive when threshold exceeded


def _get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def _rotate_logs_if_needed():
    """
    Automatic audit log rotation.
    When audit_logs exceeds AUDIT_LOG_MAX (5) records:
    - Move the oldest AUDIT_ROTATE_COUNT (5) records to audit_logs_archive
    - Preserve timestamp, officer_id, action, and result
    - No records are permanently deleted
    """
    conn = _get_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(*) as cnt FROM audit_logs")
    count = cursor.fetchone()["cnt"]

    if count > AUDIT_LOG_MAX:
        # Get the oldest 5 records to archive
        cursor.execute("""
            SELECT log_id, officer_id, action_type, search_query, timestamp, result_status
            FROM audit_logs
            ORDER BY timestamp ASC
            LIMIT ?
        """, (AUDIT_ROTATE_COUNT,))
        rows = cursor.fetchall()

        # Insert into archive
        for row in rows:
            cursor.execute("""
                INSERT OR IGNORE INTO audit_logs_archive
                    (log_id, officer_id, action_type, search_query, timestamp, result_status)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (row["log_id"], row["officer_id"], row["action_type"],
                  row["search_query"], row["timestamp"], row["result_status"]))

        # Delete the archived records from active table
        oldest_ids = [row["log_id"] for row in rows]
        placeholders = ",".join(["?"] * len(oldest_ids))
        cursor.execute(f"DELETE FROM audit_logs WHERE log_id IN ({placeholders})", oldest_ids)

        conn.commit()

    conn.close()


def log_action(officer_id: str, action_type: str, search_query: str, result_status: str):
    """
    Insert an audit log entry and trigger rotation if needed.
    action_type: 'SEARCH' | 'REGISTRATION' | 'AUTH_SUCCESS' | 'AUTH_FAILURE' | etc.
    result_status: 'SUCCESS' | 'FAILURE' | 'RATE_LIMITED' | etc.
    """
    conn = _get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO audit_logs (officer_id, action_type, search_query, result_status)
        VALUES (?, ?, ?, ?)
    """, (officer_id, action_type, search_query, result_status))
    conn.commit()
    conn.close()

    # Check if rotation is needed after logging
    _rotate_logs_if_needed()


def get_audit_logs(limit: int = 50) -> list:
    """Retrieve the most recent active audit log entries."""
    conn = _get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT ?
    """, (limit,))
    rows = [dict(r) for r in cursor.fetchall()]
    conn.close()
    return rows


def get_archived_logs(limit: int = 100) -> list:
    """Retrieve archived audit log entries."""
    conn = _get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT * FROM audit_logs_archive ORDER BY timestamp DESC LIMIT ?
    """, (limit,))
    rows = [dict(r) for r in cursor.fetchall()]
    conn.close()
    return rows


def get_audit_stats() -> dict:
    """Get counts for active and archived audit logs."""
    conn = _get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) as cnt FROM audit_logs")
    active = cursor.fetchone()["cnt"]
    cursor.execute("SELECT COUNT(*) as cnt FROM audit_logs_archive")
    archived = cursor.fetchone()["cnt"]
    conn.close()
    return {"active": active, "archived": archived, "total": active + archived}
