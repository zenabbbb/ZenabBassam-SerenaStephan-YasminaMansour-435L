"""Database access for the Threat Intelligence Service (shared security.db).

Author: Serena Stephan
"""
from common.db import get_connection, init_base_tables


def init_db():
    """Create the threats table; a threat type + value pair must be unique."""
    init_base_tables()
    conn = get_connection()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS threats (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            threat_type TEXT NOT NULL,
            threat_value TEXT NOT NULL,
            description TEXT NOT NULL,
            severity TEXT NOT NULL,
            source TEXT NOT NULL,
            date_added TEXT NOT NULL,
            UNIQUE (threat_type, threat_value)
        )
    """)
    conn.commit()
    conn.close()