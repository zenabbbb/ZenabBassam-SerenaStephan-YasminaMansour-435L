"""SQLite connection and schema for the Assets service.

Author: Zenab Bassam
"""
import os
import sqlite3

DB_PATH = os.path.join(os.path.dirname(__file__), "assets.db")


def get_connection():
    """Return a SQLite connection whose rows behave like dictionaries."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Create the assets table if it does not exist."""
    conn = get_connection()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS assets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            asset_type TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            operating_system TEXT,
            department TEXT NOT NULL,
            owner TEXT NOT NULL,
            location TEXT,
            criticality TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'Active',
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.commit()
    conn.close()