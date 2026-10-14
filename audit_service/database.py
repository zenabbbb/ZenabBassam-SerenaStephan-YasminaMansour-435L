"""SQLite connection and schema for the Audit service.

Author: Zenab Bassam
"""
import os
import sqlite3

DB_PATH = os.path.join(os.path.dirname(__file__), "audit.db")


def get_connection():
    """Return a SQLite connection whose rows behave like dictionaries."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Create the logs table if it does not exist."""
    conn = get_connection()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            username TEXT,
            action TEXT NOT NULL,
            description TEXT NOT NULL,
            severity TEXT NOT NULL,
            service TEXT NOT NULL,
            timestamp TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.commit()
    conn.close()