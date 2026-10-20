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
            reporter_id INTEGER,
            affected_asset TEXT NOT NULL,
            asset_id INTEGER,
            assigned_analyst_id INTEGER,
            assigned_analyst TEXT,
            status TEXT NOT NULL DEFAULT 'Open',
            created_at TEXT NOT NULL,
            resolved_at TEXT,
            FOREIGN KEY (reporter_id) REFERENCES users(id) ON DELETE SET NULL,
            FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE SET NULL,
            FOREIGN KEY (assigned_analyst_id) REFERENCES users(id) ON DELETE SET NULL
        )
    """)
    # Add the new foreign key columns to an incidents table created before
    # this change, without deleting the existing incidents.
    columns = [row["name"] for row in conn.execute("PRAGMA table_info(incidents)")]
    if "reporter_id" not in columns:
        conn.execute("ALTER TABLE incidents ADD COLUMN reporter_id INTEGER "
                     "REFERENCES users(id) ON DELETE SET NULL")
    if "asset_id" not in columns:
        conn.execute("ALTER TABLE incidents ADD COLUMN asset_id INTEGER "
                     "REFERENCES assets(id) ON DELETE SET NULL")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS investigation_notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id INTEGER NOT NULL,
            analyst_id INTEGER NOT NULL,
            analyst_username TEXT,
            content TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (incident_id) REFERENCES incidents(id),
            FOREIGN KEY (analyst_id) REFERENCES users(id) ON DELETE CASCADE
        )
    """)
    conn.commit()
    conn.close()
