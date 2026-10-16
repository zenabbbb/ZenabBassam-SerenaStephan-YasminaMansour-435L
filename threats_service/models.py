"""Data model and validation for threat indicators.

Author: Serena Stephan
"""
import datetime
import ipaddress
import re

from threats_service.database import get_connection

TYPES = ["IP Address", "Domain", "File Hash", "Malware Signature", "Other"]
SEVERITIES = ["Low", "Medium", "High", "Critical"]
UPDATABLE = ["description", "severity", "source"]

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)([a-z0-9-]{1,63}(?<!-)\.)+[a-z]{2,63}$")
HASH_RE = re.compile(r"^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$")


def match_choice(value, choices):
    """Case-insensitive match; returns the canonical choice or None."""
    for c in choices:
        if str(value).strip().lower() == c.lower():
            return c
    return None


def now():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def clean_value(threat_type, value):
    """Validate a threat value for its type.

    Returns (clean_value, None) or (None, error_message).
    """
    value = value.strip()
    if threat_type == "IP Address":
        try:
            return str(ipaddress.ip_address(value)), None
        except ValueError:
            return None, "Invalid IP address format"
    if threat_type == "Domain":
        value = value.lower()
        if not DOMAIN_RE.match(value):
            return None, "Invalid domain format"
        return value, None
    if threat_type == "File Hash":
        value = value.lower()
        if not HASH_RE.match(value):
            return None, ("Invalid file hash format "
                          "(expected an MD5, SHA-1 or SHA-256 hexadecimal hash)")
        return value, None
    if len(value) > 255:
        return None, "Threat value is too long (maximum 255 characters)"
    return value, None


def like_pattern(text):
    """Escape LIKE wildcards so user input is matched literally."""
    escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


class ThreatModel:
    @staticmethod
    def create(threat_type, threat_value, description, severity, source):
        conn = get_connection()
        cur = conn.execute(
            "INSERT INTO threats (threat_type, threat_value, description, "
            "severity, source, date_added) VALUES (?, ?, ?, ?, ?, ?)",
            (threat_type, threat_value, description, severity, source, now()))
        conn.commit()
        new_id = cur.lastrowid
        conn.close()
        return ThreatModel.get_by_id(new_id)

    @staticmethod
    def get_by_id(threat_id):
        conn = get_connection()
        row = conn.execute("SELECT * FROM threats WHERE id = ?",
                           (threat_id,)).fetchone()
        conn.close()
        return dict(row) if row else None

    @staticmethod
    def find_duplicate(threat_type, threat_value):
        conn = get_connection()
        row = conn.execute("SELECT * FROM threats WHERE threat_type = ? "
                           "AND threat_value = ?",
                           (threat_type, threat_value)).fetchone()
        conn.close()
        return dict(row) if row else None

    @staticmethod
    def get_all():
        conn = get_connection()
        rows = conn.execute("SELECT * FROM threats ORDER BY id").fetchall()
        conn.close()
        return [dict(r) for r in rows]

    @staticmethod
    def search(threat_type=None, value=None, severity=None, source=None):
        query = "SELECT * FROM threats WHERE 1=1"
        params = []
        if threat_type:
            query += " AND threat_type = ?"
            params.append(threat_type)
        if value:
            query += " AND LOWER(threat_value) LIKE LOWER(?) ESCAPE '\\'"
            params.append(like_pattern(value))
        if severity:
            query += " AND severity = ?"
            params.append(severity)
        if source:
            query += " AND LOWER(source) LIKE LOWER(?) ESCAPE '\\'"
            params.append(like_pattern(source))
        conn = get_connection()
        rows = conn.execute(query + " ORDER BY id", params).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    @staticmethod
    def update(threat_id, fields):
        """Update only whitelisted columns (never user-supplied column names)."""
        columns = [c for c in UPDATABLE if c in fields]
        if columns:
            sets = ", ".join(f"{c} = ?" for c in columns)
            conn = get_connection()
            conn.execute(f"UPDATE threats SET {sets} WHERE id = ?",
                         [fields[c] for c in columns] + [threat_id])
            conn.commit()
            conn.close()
        return ThreatModel.get_by_id(threat_id)

    @staticmethod
    def delete(threat_id):
        conn = get_connection()
        conn.execute("DELETE FROM threats WHERE id = ?", (threat_id,))
        conn.commit()
        conn.close()