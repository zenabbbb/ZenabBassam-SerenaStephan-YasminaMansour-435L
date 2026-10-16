from common.db import get_connection, init_base_tables


def init_db():
    init_base_tables()
    conn = get_connection()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS playbooks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            description TEXT NOT NULL,
            incident_category TEXT NOT NULL,
            severity TEXT NOT NULL,
            created_by INTEGER,
            creation_date TEXT NOT NULL,
            FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS response_actions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            playbook_id INTEGER NOT NULL,
            description TEXT NOT NULL,
            step_number INTEGER NOT NULL,
            status TEXT NOT NULL DEFAULT 'Pending',
            assigned_user_id INTEGER,
            completion_date TEXT,
            UNIQUE (playbook_id, step_number),
            FOREIGN KEY (playbook_id) REFERENCES playbooks(id) ON DELETE CASCADE,
            FOREIGN KEY (assigned_user_id) REFERENCES users(id) ON DELETE SET NULL
        )
    """)
    conn.commit()
    conn.close()