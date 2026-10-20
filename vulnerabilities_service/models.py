"""Data model for vulnerabilities.

Author: Yasmina Mansour
"""
import datetime
import re

from vulnerabilities_service.database import get_connection

SEVERITIES = ["Low", "Medium", "High", "Critical"]
STATUS_FLOW = ["Open", "Under Investigation", "In Progress", "Resolved", "Closed"]
CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def match_choice(value, choices):
    """Case-insensitive match; returns the canonical choice or None."""
    for c in choices:
        if str(value).strip().lower() == c.lower():
            return c
    return None


def valid_cve(value):
    return bool(CVE_PATTERN.match(str(value).strip()))


def parse_cvss(value):
    """Return the CVSS score as a float between 0 and 10, or None if invalid."""
    if isinstance(value, bool):
        return None
    try:
        score = float(value)
    except (TypeError, ValueError):
        return None
    return score if 0.0 <= score <= 10.0 else None


def valid_date(value):
    try:
        datetime.datetime.strptime(str(value), "%Y-%m-%d")
        return True
    except ValueError:
        return False


def now():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


class VulnerabilityModel:
    @staticmethod
    def find_asset_id(affected_asset):
        """Return the id of the asset matching this name or id, or None."""
        conn = get_connection()
        row = conn.execute("SELECT id FROM assets WHERE name = ? "
                           "OR CAST(id AS TEXT) = ?",
                           (affected_asset, affected_asset)).fetchone()
        conn.close()
        return row["id"] if row else None

    @staticmethod
    def create(title, description, cve_id, cvss_score, severity,
               affected_asset, discovery_source):
        asset_id = VulnerabilityModel.find_asset_id(affected_asset)
        conn = get_connection()
        cur = conn.execute(
            "INSERT INTO vulnerabilities (title, description, cve_id, "
            "cvss_score, severity, affected_asset, asset_id, discovery_source, "
            "status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Open', ?)",
            (title, description, cve_id.upper(), cvss_score, severity,
             affected_asset, asset_id, discovery_source, now()))
        conn.commit()
        new_id = cur.lastrowid
        conn.close()
        return VulnerabilityModel.get_by_id(new_id)

    @staticmethod
    def get_by_id(vuln_id):
        conn = get_connection()
        row = conn.execute("SELECT * FROM vulnerabilities WHERE id = ?",
                           (vuln_id,)).fetchone()
        conn.close()
        return dict(row) if row else None

    @staticmethod
    def get_all():
        conn = get_connection()
        rows = conn.execute("SELECT * FROM vulnerabilities ORDER BY id").fetchall()
        conn.close()
        return [dict(r) for r in rows]

    @staticmethod
    def search(cve=None, severity=None, asset=None, status=None):
        query = "SELECT * FROM vulnerabilities WHERE 1=1"
        params = []
        if cve:
            query += " AND cve_id LIKE ?"
            params.append(f"%{cve}%")
        if severity:
            query += " AND severity = ?"
            params.append(severity)
        if asset:
            query += " AND affected_asset LIKE ?"
            params.append(f"%{asset}%")
        if status:
            query += " AND status = ?"
            params.append(status)
        conn = get_connection()
        rows = conn.execute(query + " ORDER BY id", params).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    @staticmethod
    def next_status(current):
        i = STATUS_FLOW.index(current)
        return STATUS_FLOW[i + 1] if i + 1 < len(STATUS_FLOW) else None

    @staticmethod
    def update(vuln_id, fields):
        """Update the given columns (a dict of column -> value)."""
        allowed = {"description", "severity", "status", "cvss_score", "resolved_at"}
        fields = {k: v for k, v in fields.items() if k in allowed}
        if fields:
            sets = ", ".join(f"{k} = ?" for k in fields)
            conn = get_connection()
            conn.execute(f"UPDATE vulnerabilities SET {sets} WHERE id = ?",
                         list(fields.values()) + [vuln_id])
            conn.commit()
            conn.close()
        return VulnerabilityModel.get_by_id(vuln_id)

    @staticmethod
    def delete(vuln_id):
        conn = get_connection()
        conn.execute("DELETE FROM vulnerabilities WHERE id = ?", (vuln_id,))
        conn.commit()
        conn.close()
