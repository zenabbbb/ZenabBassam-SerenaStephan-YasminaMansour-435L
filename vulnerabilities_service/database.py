"""SQLite connection and schema for the Vulnerability Management Service.

Author: Yasmina Mansour
"""
from common.db import get_connection, init_base_tables


def init_db():
    init_base_tables()  # shared tables (users, assets) exist first
    conn = get_connection()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS vulnerabilities (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            cve_id TEXT NOT NULL,
            cvss_score REAL NOT NULL,
            severity TEXT NOT NULL,
            affected_asset TEXT NOT NULL,
            asset_id INTEGER,
            discovery_source TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'Open',
            created_at TEXT NOT NULL,
            resolved_at TEXT,
            FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE SET NULL
        )
    """)
    # Add the asset_id foreign key to a vulnerabilities table created before
    # this change, without deleting the existing records.
    columns = [row["name"] for row in conn.execute("PRAGMA table_info(vulnerabilities)")]
    if "asset_id" not in columns:
        conn.execute("ALTER TABLE vulnerabilities ADD COLUMN asset_id INTEGER "
                     "REFERENCES assets(id) ON DELETE SET NULL")
    conn.commit()
    conn.close()
