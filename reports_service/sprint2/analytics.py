"""Security Data Analytics - Sprint II enhancement of the Reports service.

Author: Serena Stephan

The Sprint I reports are all-time counters. These endpoints analyse a time
window and answer questions the counters cannot:

  GET /reports/analytics/incidents      severity, category and status distribution
                                        of the incidents opened in the window, and
                                        mean / median time to resolve (overall and
                                        per severity)
  GET /reports/analytics/trends         one row per UTC day: incidents opened and
                                        resolved, successful / failed / blocked logins
  GET /reports/analytics/assets         the most affected assets: incidents in the
                                        window, critical incidents, open vulnerabilities
  GET /reports/analytics/assets/<id>    the same analysis for one asset (404 if the
                                        asset does not exist)

Roles: Security Administrator and Auditor, as for the Sprint I reports.

Query parameters (validated; anything else is a 400):
  days=N            the last N days, 1-365 (default 30), ending now
  from=YYYY-MM-DD   start date (UTC, inclusive); to=YYYY-MM-DD end date
                    (UTC, inclusive, default today); at most 366 days;
                    cannot be combined with days
  limit=N           /reports/analytics/assets only: 1-50 (default 5)
Unknown or repeated parameters are rejected, so a typo (e.g. ?day=7) is not
silently ignored.

Time zones. The Incidents service stores created_at / resolved_at in the
server's local time (datetime.now()), while the Audit service stores
logs.timestamp with SQLite's CURRENT_TIMESTAMP, which is UTC. Every window
and every result here is in UTC: incident times are interpreted in
REPORTS_LOCAL_TZ (an IANA name such as Asia/Beirut; default: the time zone
of the server) and converted to UTC, and the UTC window bounds are converted
to local time before they are compared with incident columns. Logs are
compared in UTC directly. Without this an incident and the failed logins
that preceded it could land on different days of the trend.
"""
import datetime
import os
import re
import statistics
from contextlib import closing

from flask import Blueprint, jsonify, request

from common.auth import ADMIN, AUDITOR, roles_required
from common.db import get_connection
from serena_shared.service_runtime import error_response

UTC = datetime.timezone.utc
STAMP = "%Y-%m-%d %H:%M:%S"
SEVERITIES = ["Low", "Medium", "High", "Critical"]
DONE = ("Resolved", "Closed")
DEFAULT_DAYS, MAX_DAYS, MAX_RANGE_DAYS = 30, 365, 366
DEFAULT_LIMIT, MAX_LIMIT = 5, 50
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_INT = re.compile(r"[0-9]{1,6}")

MAX_SQLITE_INT = 2 ** 63 - 1

bp = Blueprint("reports_analytics", __name__)
_state = {"audit": lambda action, description: None}


class BadParameter(ValueError):
    """An invalid query parameter: answered with 400 and this message."""


def local_tz():
    """Time zone in which the Incidents service writes its timestamps."""
    name = os.environ.get("REPORTS_LOCAL_TZ")
    if name:
        from zoneinfo import ZoneInfo
        return ZoneInfo(name)
    return datetime.datetime.now().astimezone().tzinfo


def to_utc(local_text, tz):
    """'YYYY-MM-DD HH:MM:SS' in local time -> aware UTC datetime (None if unparseable)."""
    try:
        return datetime.datetime.strptime(local_text, STAMP).replace(tzinfo=tz).astimezone(UTC)
    except (TypeError, ValueError):
        return None


def to_local_text(utc_dt, tz):
    return utc_dt.astimezone(tz).strftime(STAMP)


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------- parameters
def _int_param(args, name, low, high):
    raw = args[name].strip()
    if not _INT.fullmatch(raw):        # ASCII digits only: no "-1", "1e3", "²", " "
        raise BadParameter(f"{name} must be a whole number from {low} to {high}")
    value = int(raw)
    if not low <= value <= high:
        raise BadParameter(f"{name} must be a whole number from {low} to {high}")
    return value


def _date_param(args, name):
    raw = args[name].strip()
    try:
        if not _DATE.fullmatch(raw):
            raise ValueError
        return datetime.datetime.strptime(raw, "%Y-%m-%d").replace(tzinfo=UTC)
    except ValueError:
        raise BadParameter(f"{name} must be a real date in the form YYYY-MM-DD") from None


def parse_window(args, allowed=("days", "from", "to"), now=None):
    """Validate the query string and return (start, end, extra) in UTC; end is exclusive."""
    unknown = sorted(set(args) - set(allowed))
    if unknown:
        raise BadParameter(f"Unknown parameter(s): {', '.join(unknown)}. "
                           f"Allowed: {', '.join(allowed)}")
    repeated = sorted(k for k in args if len(args.getlist(k)) > 1)
    if repeated:
        raise BadParameter(f"Parameter(s) given more than once: {', '.join(repeated)}")
    now = now or datetime.datetime.now(UTC)
    if "days" in args and ("from" in args or "to" in args):
        raise BadParameter("Use either days or from/to, not both")
    if "from" in args or "to" in args:
        if "from" not in args:
            raise BadParameter("to requires from")
        start = _date_param(args, "from")
        end_day = _date_param(args, "to") if "to" in args else now.replace(
            hour=0, minute=0, second=0, microsecond=0)
        if end_day < start:
            raise BadParameter("to must not be earlier than from")
        if (end_day - start).days + 1 > MAX_RANGE_DAYS:
            raise BadParameter(f"The range from/to can cover at most {MAX_RANGE_DAYS} days")
        end = end_day + datetime.timedelta(days=1)
    else:
        days = _int_param(args, "days", 1, MAX_DAYS) if "days" in args else DEFAULT_DAYS
        end = now.replace(microsecond=0)
        start = end - datetime.timedelta(days=days)
    extra = {}
    if "limit" in allowed:
        extra["limit"] = (_int_param(args, "limit", 1, MAX_LIMIT)
                          if "limit" in args else DEFAULT_LIMIT)
    return start, end, extra


def window_info(start, end):
    # both window forms cover whole days: days=N, or inclusive from/to dates
    return {"from": iso(start), "to": iso(end), "timezone": "UTC",
            "days": round((end - start).total_seconds() / 86400)}


# ---------------------------------------------------------------- analytics
def _incidents_in(conn, start, end, tz, asset_id=None):
    """Incidents opened in [start, end): compared in local time, returned with UTC times."""
    sql = ("SELECT id, title, category, severity, status, asset_id, affected_asset, "
           "created_at, resolved_at FROM incidents WHERE created_at >= ? AND created_at < ?")
    params = [to_local_text(start, tz), to_local_text(end, tz)]
    if asset_id is not None:
        sql += " AND asset_id = ?"
        params.append(asset_id)
    result = []
    for row in conn.execute(sql + " ORDER BY created_at", params):
        item = dict(row)
        item["created_utc"] = to_utc(item["created_at"], tz)
        item["resolved_utc"] = to_utc(item["resolved_at"], tz)
        result.append(item)
    return result


def _hours(values):
    if not values:
        return None
    return round(sum(values) / len(values), 2)


def resolution_stats(incidents):
    """Mean / median time to resolve (hours) for incidents that have resolved_at."""
    durations = {}
    for i in incidents:
        if i["created_utc"] and i["resolved_utc"] and i["resolved_utc"] >= i["created_utc"]:
            hours = (i["resolved_utc"] - i["created_utc"]).total_seconds() / 3600
            durations.setdefault(i["severity"], []).append(hours)
    every = [h for values in durations.values() for h in values]
    return {
        "resolved_count": len(every),
        "mean_hours": _hours(every),
        "median_hours": round(statistics.median(every), 2) if every else None,
        "mean_hours_by_severity": {s: _hours(durations.get(s, [])) for s in SEVERITIES},
    }


def incident_analytics(conn, start, end, tz):
    incidents = _incidents_in(conn, start, end, tz)
    by_severity = {s: 0 for s in SEVERITIES}
    by_category, by_status = {}, {}
    for i in incidents:
        by_severity[i["severity"]] = by_severity.get(i["severity"], 0) + 1
        by_category[i["category"]] = by_category.get(i["category"], 0) + 1
        by_status[i["status"]] = by_status.get(i["status"], 0) + 1
    unresolved = sum(1 for i in incidents if i["status"] not in DONE)
    return {
        "window": window_info(start, end),
        "incidents_opened": len(incidents),
        "still_unresolved": unresolved,
        "severity_distribution": by_severity,
        "category_distribution": dict(sorted(by_category.items(), key=lambda kv: (-kv[1], kv[0]))),
        "status_distribution": by_status,
        "time_to_resolve": resolution_stats(incidents),
    }


def trend_analytics(conn, start, end, tz):
    first, last = start.date(), (end - datetime.timedelta(seconds=1)).date()
    days = {}
    day = first
    while day <= last:
        days[day.isoformat()] = {"date": day.isoformat(), "incidents_opened": 0,
                                 "incidents_resolved": 0, "successful_logins": 0,
                                 "failed_logins": 0, "blocked_logins": 0}
        day += datetime.timedelta(days=1)

    for i in _incidents_in(conn, start, end, tz):
        if i["created_utc"] and i["created_utc"].date().isoformat() in days:
            days[i["created_utc"].date().isoformat()]["incidents_opened"] += 1
    resolved = conn.execute(
        "SELECT resolved_at FROM incidents WHERE resolved_at >= ? AND resolved_at < ?",
        (to_local_text(start, tz), to_local_text(end, tz))).fetchall()
    for (resolved_at,) in resolved:
        moment = to_utc(resolved_at, tz)
        if moment and moment.date().isoformat() in days:
            days[moment.date().isoformat()]["incidents_resolved"] += 1

    # logs.timestamp is already UTC: compared and grouped without conversion
    logins = conn.execute(
        "SELECT substr(timestamp, 1, 10) AS day, action, COUNT(*) AS n FROM logs "
        "WHERE timestamp >= ? AND timestamp < ? "
        "AND action IN ('LOGIN_SUCCESS', 'LOGIN_FAILED', 'LOGIN_BLOCKED') "
        "GROUP BY day, action", (start.strftime(STAMP), end.strftime(STAMP))).fetchall()
    field = {"LOGIN_SUCCESS": "successful_logins", "LOGIN_FAILED": "failed_logins",
             "LOGIN_BLOCKED": "blocked_logins"}
    for day_text, action, n in logins:
        if day_text in days:
            days[day_text][field[action]] += n
    series = list(days.values())
    totals = {k: sum(d[k] for d in series) for k in series[0] if k != "date"}
    return {"window": window_info(start, end), "totals": totals, "daily": series}


def _open_vulnerabilities(conn, asset_ids):
    if not asset_ids:
        return {}
    marks = ", ".join("?" for _ in asset_ids)
    rows = conn.execute(
        f"SELECT asset_id, COUNT(*) AS n, MAX(cvss_score) AS worst FROM vulnerabilities "
        f"WHERE asset_id IN ({marks}) AND status NOT IN (?, ?) GROUP BY asset_id",
        [*asset_ids, *DONE]).fetchall()
    return {r["asset_id"]: (r["n"], r["worst"]) for r in rows}


def asset_ranking(conn, start, end, tz, limit):
    per_asset = {}
    for i in _incidents_in(conn, start, end, tz):
        if i["asset_id"] is None:
            continue
        entry = per_asset.setdefault(i["asset_id"], {"incidents": 0, "critical_incidents": 0})
        entry["incidents"] += 1
        entry["critical_incidents"] += i["severity"] == "Critical"
    ranked = sorted(per_asset.items(),
                    key=lambda kv: (-kv[1]["incidents"], -kv[1]["critical_incidents"], kv[0]))
    top = ranked[:limit]
    ids = [asset_id for asset_id, _ in top]
    assets = {}
    if ids:
        marks = ", ".join("?" for _ in ids)
        for row in conn.execute(f"SELECT id, name, asset_type, criticality FROM assets "
                                f"WHERE id IN ({marks})", ids):
            assets[row["id"]] = dict(row)
    vulns = _open_vulnerabilities(conn, ids)
    result = []
    for rank, (asset_id, counts) in enumerate(top, start=1):
        info = assets.get(asset_id, {"id": asset_id, "name": None, "asset_type": None,
                                     "criticality": None})
        open_vulns, worst = vulns.get(asset_id, (0, None))
        result.append({"rank": rank, "asset_id": asset_id, "name": info["name"],
                       "asset_type": info["asset_type"], "criticality": info["criticality"],
                       "incidents": counts["incidents"],
                       "critical_incidents": counts["critical_incidents"],
                       "open_vulnerabilities": open_vulns, "highest_open_cvss": worst})
    return {"window": window_info(start, end), "assets_with_incidents": len(per_asset),
            "limit": limit, "most_affected_assets": result}


def single_asset(conn, asset_id, start, end, tz):
    asset = conn.execute("SELECT id, name, asset_type, criticality, department, status "
                         "FROM assets WHERE id = ?", (asset_id,)).fetchone()
    if asset is None:
        return None
    incidents = _incidents_in(conn, start, end, tz, asset_id=asset_id)
    by_severity = {s: 0 for s in SEVERITIES}
    for i in incidents:
        by_severity[i["severity"]] = by_severity.get(i["severity"], 0) + 1
    open_vulns, worst = _open_vulnerabilities(conn, [asset_id]).get(asset_id, (0, None))
    return {
        "window": window_info(start, end), "asset": dict(asset),
        "incidents": len(incidents), "severity_distribution": by_severity,
        "time_to_resolve": resolution_stats(incidents),
        "open_vulnerabilities": open_vulns, "highest_open_cvss": worst,
        "recent_incidents": [{"id": i["id"], "title": i["title"], "severity": i["severity"],
                              "status": i["status"], "created_at": iso(i["created_utc"])
                              if i["created_utc"] else None}
                             for i in incidents[-5:][::-1]],
    }


# ---------------------------------------------------------------- routes
def _respond(name, builder, allowed=("days", "from", "to")):
    """Validate parameters, run the analysis on one connection, wrap the result."""
    try:
        start, end, extra = parse_window(request.args, allowed)
    except BadParameter as exc:
        return error_response(str(exc), 400)
    with closing(get_connection()) as conn:
        data = builder(conn, start, end, local_tz(), **extra)
    if data is None:
        return error_response("Asset not found", 404)
    _state["audit"]("ANALYTICS_GENERATED", f"{name} analytics generated")
    return jsonify({"status": "success", "analytics": name,
                    "generated_at": iso(datetime.datetime.now(UTC)), "data": data}), 200


@bp.route("/reports/analytics/incidents", methods=["GET"])
@roles_required(ADMIN, AUDITOR)
def incidents_analytics():
    """Route owner: Serena Stephan. Incident distribution and time to resolve."""
    return _respond("Incident", incident_analytics)


@bp.route("/reports/analytics/trends", methods=["GET"])
@roles_required(ADMIN, AUDITOR)
def trends_analytics():
    """Route owner: Serena Stephan. Daily incident and login trend (UTC days)."""
    return _respond("Daily Trend", trend_analytics)


@bp.route("/reports/analytics/assets", methods=["GET"])
@roles_required(ADMIN, AUDITOR)
def assets_analytics():
    """Route owner: Serena Stephan. Most affected assets."""
    return _respond("Most Affected Assets", asset_ranking, ("days", "from", "to", "limit"))


@bp.route("/reports/analytics/assets/<int:asset_id>", methods=["GET"])
@roles_required(ADMIN, AUDITOR)
def asset_analytics(asset_id):
    """Route owner: Serena Stephan. Incident and vulnerability analysis of one asset."""
    if asset_id > MAX_SQLITE_INT:      # cannot exist; SQLite would raise OverflowError
        return error_response("Asset not found", 404)
    return _respond("Asset", lambda conn, start, end, tz: single_asset(conn, asset_id,
                                                                        start, end, tz))


def install(reports_app):
    """Register the blueprint on the Sprint I app (before the first request);
    results are audited with the Sprint I app's audit() like its own reports."""
    _state["audit"] = lambda action, description: reports_app.audit(action, description)
    if "reports_analytics" not in reports_app.app.blueprints:
        reports_app.app.register_blueprint(bp)
