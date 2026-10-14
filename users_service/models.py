"""Data access and validation logic for users.

Author: Zenab Bassam
"""
import re

from werkzeug.security import check_password_hash, generate_password_hash

from users_service.database import get_connection

STATUSES = ["Active", "Inactive", "Suspended"]
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
UPDATABLE = {"full_name", "email", "department", "role", "status"}


class UserModel:
    """All database operations and validation rules for users."""

    @staticmethod
    def valid_email(email):
        """Return True if the email has a valid format."""
        return bool(EMAIL_RE.match(email or ""))

    @staticmethod
    def valid_password(password):
        """Password must be 8+ characters with at least a letter and digit."""
        return (isinstance(password, str) and len(password) >= 8
                and re.search(r"[A-Za-z]", password) is not None
                and re.search(r"\d", password) is not None)

    @staticmethod
    def to_dict(row):
        """Convert a row to a dict without the password hash."""
        if row is None:
            return None
        data = dict(row)
        data.pop("password_hash", None)
        return data

    @staticmethod
    def count():
        """Return the number of users."""
        conn = get_connection()
        n = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        conn.close()
        return n

    @staticmethod
    def create(full_name, username, email, password, department, role):
        """Insert a user with a hashed password and return the new id."""
        conn = get_connection()
        try:
            cur = conn.execute(
                "INSERT INTO users (full_name, username, email, "
                "password_hash, department, role) VALUES (?,?,?,?,?,?)",
                (full_name, username, email,
                 generate_password_hash(password), department, role))
            conn.commit()
            return cur.lastrowid
        finally:
            conn.close()

    @staticmethod
    def get_by_username(username):
        """Return the user row with this username, or None."""
        conn = get_connection()
        row = conn.execute("SELECT * FROM users WHERE username=?",
                           (username,)).fetchone()
        conn.close()
        return row

    @staticmethod
    def get_by_id(user_id):
        """Return the user row with this id, or None."""
        conn = get_connection()
        row = conn.execute("SELECT * FROM users WHERE id=?",
                           (user_id,)).fetchone()
        conn.close()
        return row

    @staticmethod
    def get_all():
        """Return all users."""
        conn = get_connection()
        rows = conn.execute("SELECT * FROM users").fetchall()
        conn.close()
        return rows

    @staticmethod
    def update(user_id, fields):
        """Update whitelisted fields of a user."""
        fields = {k: v for k, v in fields.items() if k in UPDATABLE}
        if not fields:
            return
        sets = ", ".join(f"{k}=?" for k in fields)
        conn = get_connection()
        try:
            conn.execute(f"UPDATE users SET {sets} WHERE id=?",
                         (*fields.values(), user_id))
            conn.commit()
        finally:
            conn.close()

    @staticmethod
    def delete(user_id):
        """Delete a user by id."""
        conn = get_connection()
        conn.execute("DELETE FROM users WHERE id=?", (user_id,))
        conn.commit()
        conn.close()

    @staticmethod
    def touch_login(user_id):
        """Record the time of the last successful login."""
        conn = get_connection()
        conn.execute("UPDATE users SET last_login=CURRENT_TIMESTAMP "
                     "WHERE id=?", (user_id,))
        conn.commit()
        conn.close()

    @staticmethod
    def check_password(row, password):
        """Verify a plain password against the stored hash."""
        return check_password_hash(row["password_hash"], password)