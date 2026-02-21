"""
Rate Limiter module for Secure KYC System.
Limits repeated search attempts by the same officer within a time window.
"""

import sqlite3
from datetime import datetime, timedelta
from backend.config import RATE_LIMIT_MAX, RATE_LIMIT_WINDOW_SECONDS, DB_PATH


def _get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def check_rate_limit(officer_id: str) -> bool:
    """
    Check if the officer is within the allowed search rate limit.
    Returns True if the officer is allowed to search, False if rate-limited.
    """
    conn = _get_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM rate_limit WHERE officer_id = ?", (officer_id,))
    row = cursor.fetchone()

    if row is None:
        conn.close()
        return True  # no record yet, allowed

    last_time = datetime.strptime(row["last_attempt_time"], "%Y-%m-%d %H:%M:%S")
    window_start = datetime.now() - timedelta(seconds=RATE_LIMIT_WINDOW_SECONDS)

    if last_time < window_start:
        # Window has expired — reset the counter
        cursor.execute("""
            UPDATE rate_limit SET attempt_count = 0, last_attempt_time = ?
            WHERE officer_id = ?
        """, (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), officer_id))
        conn.commit()
        conn.close()
        return True

    if row["attempt_count"] >= RATE_LIMIT_MAX:
        conn.close()
        return False  # rate limited

    conn.close()
    return True


def record_attempt(officer_id: str):
    """Record a search attempt for the given officer."""
    conn = _get_connection()
    cursor = conn.cursor()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    cursor.execute("SELECT * FROM rate_limit WHERE officer_id = ?", (officer_id,))
    row = cursor.fetchone()

    if row is None:
        cursor.execute("""
            INSERT INTO rate_limit (officer_id, attempt_count, last_attempt_time)
            VALUES (?, 1, ?)
        """, (officer_id, now))
    else:
        cursor.execute("""
            UPDATE rate_limit SET attempt_count = attempt_count + 1, last_attempt_time = ?
            WHERE officer_id = ?
        """, (now, officer_id))

    conn.commit()
    conn.close()
