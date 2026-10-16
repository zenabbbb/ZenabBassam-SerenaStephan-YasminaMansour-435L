"""Database access for the Assets service (shared security.db).

Author: Zenab Bassam
"""
from common.db import get_connection, init_base_tables


def init_db():
    """Create the assets table (defined in common/db.py)."""
    init_base_tables()