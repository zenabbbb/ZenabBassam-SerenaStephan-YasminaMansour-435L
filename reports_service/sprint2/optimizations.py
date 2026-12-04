"""Sprint II performance optimisations for the Reports service.

Author: Serena Stephan

The Sprint I files (reports_service/app.py, models.py) are not modified.
install() switches the running app to OptimizedReportModel; the Sprint II
entry point (serve.py) calls it, and the profiling scripts call it for the
"after" measurements. uninstall() restores the previous model.

Measured on the Sprint I code first (cProfile, 6 reports x 200 requests on
5,000 incidents / 20,000 log entries): 5,400 SQLite connections were opened
for 1,200 requests and 10,800 statements executed (half of them the
PRAGMA foreign_keys that every new connection runs); Connection.close took
7.7 s and connect 1.2 s of 20.4 s. Every number in a report is a separate
scalar()/rows() call with its own connection: the summary opens 7, the
activity report 6, the vulnerability report 5.

  O1  Connection reuse. One long-lived read connection per (process,
      thread, database path) replaces the open/close around every query.
      Reports only read, so no transaction is ever left open on it.
  O2  Aggregated queries. Counts that Sprint I asks for one by one come from
      one statement: the summary is a single SELECT of seven sub-queries,
      and each statistics report reads its totals and both breakdowns from
      one GROUP BY over two columns, folded in Python. The activity
      report needs one GROUP BY action instead of separate scans of the logs
      table (three in Sprint I, five with C1): the login counters and the
      top-5 list are derived from it.

The results are identical to the Sprint I model with the C1 correction
(reports_service/sprint2/corrections.py), which test_sprint2_optimizations.py
checks report by report on the same data.
"""
import os
import sqlite3
import threading

import common.db as shared_db
from reports_service import models as base

_local = threading.local()
_saved = {}


def connection():
    """O1: one long-lived connection per (process, thread, database path)."""
    key = (os.getpid(), shared_db.DB_PATH)
    conn = getattr(_local, "conn", None)
    if conn is None or getattr(_local, "key", None) != key:
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass
        conn = shared_db.get_connection()
        _local.conn, _local.key = conn, key
    return conn


def close_connection():
    conn = getattr(_local, "conn", None)
    if conn is not None:
        conn.close()
        _local.conn = None


def _one(sql, params=()):
    return dict(connection().execute(sql, params).fetchone())


def _all(sql, params=()):
    return [dict(r) for r in connection().execute(sql, params).fetchall()]


def _crosstab(table, first, second):
    """O2: one GROUP BY over two columns -> total and both breakdowns.

    table/first/second are constants of this module, never user input.
    """
    return _all(f"SELECT {first} AS a, {second} AS b, COUNT(*) AS n "
                f"FROM {table} GROUP BY {first}, {second} ORDER BY {first}, {second}")


def _fold(rows, known_a=(), known_b=()):
    """Turn crosstab rows into (total, counts by a, counts by b) like group_counts()."""
    by_a = {value: 0 for value in known_a}
    by_b = {value: 0 for value in known_b}
    for r in rows:
        by_a[r["a"]] = by_a.get(r["a"], 0) + r["n"]
        by_b[r["b"]] = by_b.get(r["b"], 0) + r["n"]
    return sum(r["n"] for r in rows), by_a, by_b


class OptimizedReportModel:
    """Same interface and results as CorrectedReportModel (Sprint I + C1)."""

    @staticmethod
    def summary():
        return _one(
            "SELECT (SELECT COUNT(*) FROM users) AS users, "
            "(SELECT COUNT(*) FROM assets) AS assets, "
            "(SELECT COUNT(*) FROM incidents) AS total_incidents, "
            "(SELECT COUNT(*) FROM incidents WHERE status NOT IN (?, ?)) AS open_incidents, "
            "(SELECT COUNT(*) FROM threats) AS total_threats, "
            "(SELECT COUNT(*) FROM threats WHERE severity = 'Critical') AS critical_threats, "
            "(SELECT COUNT(*) FROM vulnerabilities WHERE status NOT IN (?, ?)) "
            "AS open_vulnerabilities", base.DONE + base.DONE)

    @staticmethod
    def incidents():
        total, by_severity, by_status = _fold(
            _crosstab("incidents", "severity", "status"),
            base.SEVERITIES, base.INCIDENT_STATUSES)
        return {"total_incidents": total, "by_severity": by_severity, "by_status": by_status}

    @staticmethod
    def assets():
        total, by_type, by_criticality = _fold(_crosstab("assets", "asset_type", "criticality"))
        return {"total_assets": total, "critical_assets": by_criticality.get("Critical", 0),
                "by_type": by_type}

    @staticmethod
    def threats():
        total, by_severity, by_type = _fold(
            _crosstab("threats", "severity", "threat_type"), base.SEVERITIES, base.THREAT_TYPES)
        return {
            "total_threats": total, "by_severity": by_severity, "by_type": by_type,
            "recent_threats": _all(
                "SELECT id, threat_type, threat_value, severity, source, date_added "
                "FROM threats ORDER BY id DESC LIMIT 5"),
        }

    @staticmethod
    def vulnerabilities():
        total, by_severity, by_status = _fold(
            _crosstab("vulnerabilities", "severity", "status"),
            base.SEVERITIES, base.VULN_STATUSES)
        return {
            "total_vulnerabilities": total, "by_severity": by_severity, "by_status": by_status,
            "critical_count": by_severity.get("Critical", 0),
            "critical_vulnerabilities": _all(
                "SELECT id, title, cve_id, cvss_score, affected_asset, status "
                "FROM vulnerabilities WHERE severity = 'Critical' "
                "ORDER BY cvss_score DESC LIMIT 10"),
        }

    @staticmethod
    def activity():
        """O2: one GROUP BY action gives every counter and the top-5 list."""
        per_action = _all("SELECT action, COUNT(*) AS count FROM logs GROUP BY action")
        logins = [r for r in per_action if _ascii_lower(r["action"]).startswith("login")]
        top = sorted(per_action, key=lambda r: (-r["count"], r["action"]))[:5]
        return {
            "total_activities": sum(r["count"] for r in per_action),
            "login_attempts": sum(r["count"] for r in logins),
            "failed_login_attempts": sum(r["count"] for r in logins
                                         if "fail" in _ascii_lower(r["action"])),
            "blocked_login_attempts": sum(r["count"] for r in logins
                                          if r["action"] == "LOGIN_BLOCKED"),
            "successful_logins": sum(r["count"] for r in logins
                                     if r["action"] == "LOGIN_SUCCESS"),
            "most_performed_actions": top,
            "recent_activities": _all(
                "SELECT timestamp, username, action, description, service "
                "FROM logs ORDER BY id DESC LIMIT 5"),
        }


# SQLite's LIKE is case-insensitive for ASCII letters only; this mirrors it exactly.
_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def _ascii_lower(text):
    return text.translate(_ASCII_LOWER)

def install(reports_app):
    """Switch the Sprint I app to the optimised model (routes resolve it at call time)."""
    if reports_app.app.config.get("REPORTS_OPTIMIZED"):
        return
    _saved["model"] = reports_app.ReportModel
    reports_app.ReportModel = OptimizedReportModel
    reports_app.app.config["REPORTS_OPTIMIZED"] = True


def uninstall(reports_app):
    """Restore the model that was active before install() (tests and profiling)."""
    if not reports_app.app.config.get("REPORTS_OPTIMIZED"):
        return
    reports_app.ReportModel = _saved["model"]
    reports_app.app.config["REPORTS_OPTIMIZED"] = False
    close_connection()
