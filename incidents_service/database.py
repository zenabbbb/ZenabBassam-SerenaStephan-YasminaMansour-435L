"""SQLite connection and schema for the Incident Management Service.

Author: Yasmina Mansour
"""

from common.db import get_connection, init_base_tables


def init_db():
    init_base_tables()  # users must exist before incidents
    conn = get_connection()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            category TEXT NOT NULL,
            severity TEXT NOT NULL,
            reporter TEXT NOT NULL,
            affected_asset TEXT NOT NULL,
            assigned_analyst_id INTEGER,
            assigned_analyst TEXT,
            status TEXT NOT NULL DEFAULT 'Open',
            created_at TEXT NOT NULL,
            resolved_at TEXT,
            FOREIGN KEY (assigned_analyst_id) REFERENCES users(id) ON DELETE SET NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS investigation_notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id INTEGER NOT NULL,
            analyst_id INTEGER NOT NULL,
            analyst_username TEXT,
            content TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (incident_id) REFERENCES incidents(id),
            FOREIGN KEY (analyst_id) REFERENCES users(id)
        )
    """)
    conn.commit()
    conn.close()