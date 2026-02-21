"""
Database module for Secure KYC System.
Handles SQLite schema creation and all database operations.
All customer data stored is encrypted — no plaintext in the database.
"""

import sqlite3
import hashlib
import os
from backend.config import DB_PATH


def get_connection():
    """Get a SQLite connection to the customers database."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Initialize the database schema: customers, token_index, audit_logs, audit_logs_archive, officers, rate_limit."""
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS customers (
            record_id INTEGER PRIMARY KEY AUTOINCREMENT,
            customer_id TEXT UNIQUE NOT NULL,
            enc_name TEXT NOT NULL,
            enc_phone TEXT NOT NULL,
            enc_pan TEXT NOT NULL,
            enc_address TEXT NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS token_index (
            token_hash TEXT NOT NULL,
            record_id INTEGER NOT NULL,
            FOREIGN KEY (record_id) REFERENCES customers(record_id)
        )
    """)

    cursor.execute("""
        CREATE INDEX IF NOT EXISTS idx_token_hash ON token_index(token_hash)
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs (
            log_id INTEGER PRIMARY KEY AUTOINCREMENT,
            officer_id TEXT NOT NULL,
            action_type TEXT NOT NULL,
            search_query TEXT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            result_status TEXT NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs_archive (
            log_id INTEGER PRIMARY KEY,
            officer_id TEXT NOT NULL,
            action_type TEXT NOT NULL,
            search_query TEXT,
            timestamp DATETIME,
            result_status TEXT NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS officers (
            officer_id TEXT PRIMARY KEY,
            key_hash TEXT NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS rate_limit (
            officer_id TEXT PRIMARY KEY,
            attempt_count INTEGER DEFAULT 0,
            last_attempt_time DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)

    conn.commit()
    conn.close()


def get_next_customer_id() -> str:
    """Generate the next sequential customer ID (CIF00000001, CIF00000002, ...)."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) as cnt FROM customers")
    count = cursor.fetchone()["cnt"]
    conn.close()
    return f"CIF{count + 1:08d}"


def insert_customer(customer_id: str, enc_name: str, enc_phone: str,
                    enc_pan: str, enc_address: str, token_hashes: list) -> int:
    """
    Insert an encrypted customer record and its token hashes.
    Returns the record_id of the new row.
    """
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO customers (customer_id, enc_name, enc_phone, enc_pan, enc_address)
        VALUES (?, ?, ?, ?, ?)
    """, (customer_id, enc_name, enc_phone, enc_pan, enc_address))

    record_id = cursor.lastrowid

    for th in token_hashes:
        cursor.execute("""
            INSERT INTO token_index (token_hash, record_id) VALUES (?, ?)
        """, (th, record_id))

    conn.commit()
    conn.close()
    return record_id


def search_by_token_hashes(token_hashes: list) -> list:
    """
    Search the token_index for record IDs matching ANY of the given token hashes.
    Returns a list of record_ids sorted by match count (best matches first).
    """
    if not token_hashes:
        return []

    conn = get_connection()
    cursor = conn.cursor()

    placeholders = ",".join(["?"] * len(token_hashes))
    cursor.execute(f"""
        SELECT record_id, COUNT(*) as match_count
        FROM token_index
        WHERE token_hash IN ({placeholders})
        GROUP BY record_id
        ORDER BY match_count DESC
    """, token_hashes)

    results = [row["record_id"] for row in cursor.fetchall()]
    conn.close()
    return results


def get_customer_by_record_id(record_id: int) -> dict:
    """Fetch a single encrypted customer row by record_id."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM customers WHERE record_id = ?", (record_id,))
    row = cursor.fetchone()
    conn.close()
    if row:
        return dict(row)
    return None


def get_customer_by_customer_id(customer_id: str) -> dict:
    """Fetch a single encrypted customer row by customer_id (CIF...)."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM customers WHERE customer_id = ?", (customer_id,))
    row = cursor.fetchone()
    conn.close()
    if row:
        return dict(row)
    return None


def get_all_customers() -> list:
    """Fetch all encrypted customer rows."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM customers")
    rows = [dict(r) for r in cursor.fetchall()]
    conn.close()
    return rows


# --- Officer Authentication ---

def _hash_security_key(key: str) -> str:
    """Hash a security key using SHA-256. Never store plaintext keys."""
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def register_officer(officer_id: str, security_key: str) -> bool:
    """
    Register an officer with a hashed security key.
    Returns True if successful, False if officer already exists.
    """
    conn = get_connection()
    cursor = conn.cursor()
    try:
        cursor.execute("""
            INSERT INTO officers (officer_id, key_hash) VALUES (?, ?)
        """, (officer_id, _hash_security_key(security_key)))
        conn.commit()
        conn.close()
        return True
    except sqlite3.IntegrityError:
        conn.close()
        return False


def authenticate_officer(officer_id: str, security_key: str) -> bool:
    """
    Verify officer credentials by comparing hashed security key.
    Returns True if authentication succeeds.
    """
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT key_hash FROM officers WHERE officer_id = ?", (officer_id,))
    row = cursor.fetchone()
    conn.close()
    if row is None:
        return False
    return row["key_hash"] == _hash_security_key(security_key)


def officer_exists(officer_id: str) -> bool:
    """Check if an officer is already registered."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT 1 FROM officers WHERE officer_id = ?", (officer_id,))
    row = cursor.fetchone()
    conn.close()
    return row is not None
