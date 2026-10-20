"""Shared SQLite connection and base tables for all services.

Every service uses the same security.db file, so tables can reference
each other with real foreign keys.

Author: Zenab Bassam
"""
import os
import sqlite3

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "security.db")

USERS_SQL = """
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        full_name TEXT NOT NULL,
        username TEXT NOT NULL UNIQUE,
        email TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        department TEXT NOT NULL,
        role TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'Active',
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        last_login TEXT
    )
"""

ASSETS_SQL = """
    CREATE TABLE IF NOT EXISTS assets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        asset_type TEXT NOT NULL,
        ip_address TEXT NOT NULL,
        operating_system TEXT,
        department TEXT NOT NULL,
        owner TEXT NOT NULL,
        owner_id INTEGER,
        location TEXT,
        criticality TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'Active',
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE SET NULL
    )
"""


def get_connection():
    """Return a connection to the shared database with foreign keys enforced."""
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")  # SQLite ignores FKs without this
    return conn


def init_base_tables():
    """Create the tables other services depend on (users, assets).

    Every service calls this first, so a referenced table always exists
    no matter which service starts first.
    """
    conn = get_connection()
    conn.execute("PRAGMA journal_mode = WAL")  # allows several services at once
    conn.execute(USERS_SQL)
    conn.execute(ASSETS_SQL)
    # Add the owner_id foreign key to an assets table created before this
    # change, without deleting the existing records.
    columns = [r["name"] for r in conn.execute("PRAGMA table_info(assets)")]
    if "owner_id" not in columns:
        conn.execute("ALTER TABLE assets ADD COLUMN owner_id INTEGER "
                     "REFERENCES users(id) ON DELETE SET NULL")
    conn.commit()
    conn.close()