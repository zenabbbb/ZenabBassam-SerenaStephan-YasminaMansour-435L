"""Data access and validation logic for assets.

Author: Zenab Bassam
"""
import ipaddress

from assets_service.database import get_connection

ASSET_TYPES = ["Server", "Workstation", "Database", "Application",
               "Network Device", "Cloud Resource"]
CRITICALITY = ["Low", "Medium", "High", "Critical"]
STATUSES = ["Active", "Inactive", "Under Maintenance"]
UPDATABLE = {"name", "owner", "owner_id", "department", "criticality",
             "status", "location"}


def valid_ip(value):
    """Return True if value is a valid IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(str(value))
        return True
    except ValueError:
        return False


def match_choice(value, choices):
    """Return the choice equal to value ignoring case, or None."""
    for choice in choices:
        if str(value).strip().lower() == choice.lower():
            return choice
    return None


class AssetModel:
    """All database operations for assets."""

    @staticmethod
    def create(name, asset_type, ip_address, department, owner,
               criticality, status="Active", operating_system=None,
               location=None, owner_id=None):
        """Insert an asset and return its id."""
        conn = get_connection()
        cur = conn.execute(
            "INSERT INTO assets (name, asset_type, ip_address, "
            "operating_system, department, owner, owner_id, location, "
            "criticality, status) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (name, asset_type, ip_address, operating_system, department,
             owner, owner_id, location, criticality, status))
        conn.commit()
        new_id = cur.lastrowid
        conn.close()
        return new_id

    @staticmethod
    def get_by_id(asset_id):
        """Return one asset as a dict, or None."""
        conn = get_connection()
        row = conn.execute("SELECT * FROM assets WHERE id=?",
                           (asset_id,)).fetchone()
        conn.close()
        return dict(row) if row else None

    @staticmethod
    def get_all():
        """Return all assets."""
        conn = get_connection()
        rows = conn.execute("SELECT * FROM assets ORDER BY id").fetchall()
        conn.close()
        return [dict(r) for r in rows]

    @staticmethod
    def update(asset_id, fields):
        """Update whitelisted fields of an asset."""
        fields = {k: v for k, v in fields.items() if k in UPDATABLE}
        if not fields:
            return
        sets = ", ".join(f"{k}=?" for k in fields)
        conn = get_connection()
        conn.execute(f"UPDATE assets SET {sets}, "
                     "updated_at=CURRENT_TIMESTAMP WHERE id=?",
                     (*fields.values(), asset_id))
        conn.commit()
        conn.close()

    @staticmethod
    def delete(asset_id):
        """Delete an asset by id."""
        conn = get_connection()
        conn.execute("DELETE FROM assets WHERE id=?", (asset_id,))
        conn.commit()
        conn.close()

    @staticmethod
    def search(name=None, asset_type=None, ip_address=None, department=None,
               criticality=None):
        """Filter assets. Only the filters that are provided are applied."""
        sql, params = "SELECT * FROM assets WHERE 1=1", []
        if name:
            sql += " AND name LIKE ?"
            params.append(f"%{name}%")
        if asset_type:
            sql += " AND asset_type=? COLLATE NOCASE"
            params.append(asset_type)
        if ip_address:
            sql += " AND ip_address LIKE ?"
            params.append(f"%{ip_address}%")
        if department:
            sql += " AND department LIKE ?"
            params.append(f"%{department}%")
        if criticality:
            sql += " AND criticality=? COLLATE NOCASE"
            params.append(criticality)
        conn = get_connection()
        rows = conn.execute(sql + " ORDER BY id", params).fetchall()
        conn.close()
        return [dict(r) for r in rows]