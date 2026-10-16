"""Database access for the Audit service (shared security.db).

Author: Zenab Bassam
"""
from common.db import get_connection, init_base_tables


def init_db():
    """Create the logs table; user_id references users(id)."""
    init_base_tables()  # users must exist first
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
            timestamp TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
        )
    """)
    conn.commit()
    conn.close()