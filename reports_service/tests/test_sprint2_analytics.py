"""Tests for the Security Data Analytics enhancement (reports_service/sprint2/analytics.py).

Author: Serena Stephan
Window used with the seeded data: from=2026-03-01&to=2026-03-06 (UTC days).
Incident times are Beirut local time (UTC+2 in early March 2026), log times
are UTC. Incident 5 was opened at 01:30 local on 6 March = 23:30 UTC on
5 March, so it belongs to the 5 March bucket of the UTC trend.
"""
import datetime

import pytest

import common.db as shared_db
from reports_service.sprint2 import analytics
from reports_service.sprint2.analytics import BadParameter, parse_window
from werkzeug.datastructures import MultiDict

WINDOW = "from=2026-03-01&to=2026-03-06"
UTC = datetime.timezone.utc
NOW = datetime.datetime(2026, 12, 4, 10, 30, 15, 123456, tzinfo=UTC)


def get(client, headers, path, query=WINDOW):
    resp = client.get(f"/reports/analytics/{path}" + (f"?{query}" if query else ""),
                      headers=headers)
    return resp, resp.get_json()


# ---------------------------------------------------------------- parameters
def test_default_window_is_the_last_30_days():
    start, end, extra = parse_window(MultiDict(), now=NOW)
    assert end == NOW.replace(microsecond=0) and (end - start).days == 30 and extra == {}


def test_days_window_and_limit_default():
    start, end, extra = parse_window(MultiDict({"days": "7"}),
                                     ("days", "from", "to", "limit"), now=NOW)
    assert (end - start).days == 7 and extra == {"limit": 5}


def test_from_to_dates_are_inclusive_utc_days():
    start, end, _ = parse_window(MultiDict({"from": "2026-03-01", "to": "2026-03-06"}), now=NOW)
    assert start == datetime.datetime(2026, 3, 1, tzinfo=UTC)
    assert end == datetime.datetime(2026, 3, 7, tzinfo=UTC)


def test_from_without_to_ends_today():
    _, end, _ = parse_window(MultiDict({"from": "2026-12-01"}), now=NOW)
    assert end == datetime.datetime(2026, 12, 5, tzinfo=UTC)


@pytest.mark.parametrize("args,message", [
    ({"days": "0"}, "days must be a whole number from 1 to 365"),
    ({"days": "366"}, "from 1 to 365"),
    ({"days": "-3"}, "whole number"),
    ({"days": "7.5"}, "whole number"),
    ({"days": "²"}, "whole number"),                 # superscript two
    ({"days": "٣"}, "whole number"),                 # Arabic-Indic digit three
    ({"days": ""}, "whole number"),
    ({"days": "9999999999999999999999"}, "whole number"),
    ({"from": "2026-02-30"}, "real date"),
    ({"from": "01-03-2026"}, "real date"),
    ({"from": "2026-3-1"}, "real date"),
    ({"from": "2026-03-10", "to": "2026-03-01"}, "not be earlier"),
    ({"from": "2024-01-01", "to": "2026-01-01"}, "at most 366 days"),
    ({"to": "2026-03-01"}, "to requires from"),
    ({"days": "7", "from": "2026-03-01"}, "either days or from/to"),
    ({"day": "7"}, "Unknown parameter(s): day"),
    ({"limit": "5"}, "Unknown parameter(s): limit"),
])
def test_invalid_parameters(args, message):
    with pytest.raises(BadParameter, match=message.replace("(", r"\(").replace(")", r"\)")):
        parse_window(MultiDict(args), now=NOW)


@pytest.mark.parametrize("limit", ["0", "51", "ten"])
def test_invalid_limit(limit):
    with pytest.raises(BadParameter, match="limit must be a whole number from 1 to 50"):
        parse_window(MultiDict({"limit": limit}), ("days", "from", "to", "limit"), now=NOW)


def test_repeated_parameter_is_rejected():
    with pytest.raises(BadParameter, match="more than once: days"):
        parse_window(MultiDict([("days", "7"), ("days", "30")]), now=NOW)


def test_invalid_parameter_is_400_through_the_api(client, auditor_headers):
    resp, body = get(client, auditor_headers, "incidents", "days=500")
    assert resp.status_code == 400 and body["status"] == "error"
    assert body["message"] == "days must be a whole number from 1 to 365"


# ---------------------------------------------------------------- time zones
def test_local_tz_from_environment(monkeypatch):
    monkeypatch.setenv("REPORTS_LOCAL_TZ", "Asia/Beirut")
    winter = analytics.to_utc("2026-03-06 01:30:00", analytics.local_tz())
    summer = analytics.to_utc("2026-07-06 01:30:00", analytics.local_tz())
    assert winter == datetime.datetime(2026, 3, 5, 23, 30, tzinfo=UTC)      # UTC+2
    assert summer == datetime.datetime(2026, 7, 5, 22, 30, tzinfo=UTC)      # UTC+3 (DST)


def test_local_tz_defaults_to_the_server_zone(monkeypatch):
    monkeypatch.delenv("REPORTS_LOCAL_TZ")
    assert analytics.local_tz().utcoffset(None) is not None


def test_unparseable_timestamp_is_none():
    tz = datetime.timezone.utc
    assert analytics.to_utc("06/03/2026", tz) is None and analytics.to_utc(None, tz) is None


# ---------------------------------------------------------------- incidents
def test_incident_analytics(client, seeded, auditor_headers, audit_log):
    resp, body = get(client, auditor_headers, "incidents")
    assert resp.status_code == 200 and body["analytics"] == "Incident"
    data = body["data"]
    assert data["window"] == {"from": "2026-03-01T00:00:00Z", "to": "2026-03-07T00:00:00Z",
                              "timezone": "UTC", "days": 6}
    assert data["incidents_opened"] == 5 and data["still_unresolved"] == 3
    assert data["severity_distribution"] == {"Low": 1, "Medium": 1, "High": 1, "Critical": 2}
    assert list(data["category_distribution"].items()) == [
        ("Malware Infection", 2), ("Phishing Attack", 2), ("Unauthorized Access", 1)]
    assert data["time_to_resolve"] == {
        "resolved_count": 2, "mean_hours": 15.0, "median_hours": 15.0,
        "mean_hours_by_severity": {"Low": None, "Medium": 24.0, "High": None,
                                   "Critical": 6.0}}
    assert audit_log[-1]["action"] == "ANALYTICS_GENERATED"


def test_window_bounds_are_converted_to_local_time(client, seeded, auditor_headers):
    """2026-03-06 UTC = 02:00 on 6 March to 02:00 on 7 March in Beirut, so incident 5
    (01:30 local on 6 March) is outside it, though its local date is 6 March."""
    _, body = get(client, auditor_headers, "incidents", "from=2026-03-06&to=2026-03-06")
    assert body["data"]["incidents_opened"] == 0
    _, body = get(client, auditor_headers, "incidents", "from=2026-03-05&to=2026-03-05")
    assert body["data"]["incidents_opened"] == 2                 # incidents 4 and 5


def test_negative_resolution_time_is_ignored(client, seeded, auditor_headers):
    conn = shared_db.get_connection()
    conn.execute("UPDATE incidents SET resolved_at = '2026-03-02 08:00:00' WHERE id = 2")
    conn.commit()
    conn.close()
    _, body = get(client, auditor_headers, "incidents")
    assert body["data"]["time_to_resolve"]["resolved_count"] == 2


def test_empty_window(client, seeded, auditor_headers):
    _, body = get(client, auditor_headers, "incidents", "from=2025-01-01&to=2025-01-31")
    ttr = body["data"]["time_to_resolve"]
    assert body["data"]["incidents_opened"] == 0
    assert ttr["mean_hours"] is None and ttr["median_hours"] is None


# ---------------------------------------------------------------- trends
def test_daily_trend_in_utc(client, seeded, auditor_headers):
    resp, body = get(client, auditor_headers, "trends")
    assert resp.status_code == 200
    daily = {d["date"]: d for d in body["data"]["daily"]}
    assert list(daily) == [f"2026-03-0{d}" for d in range(1, 7)]
    assert [daily[d]["incidents_opened"] for d in daily] == [1, 2, 0, 0, 2, 0]
    assert [daily[d]["incidents_resolved"] for d in daily] == [1, 0, 1, 0, 0, 0]
    assert daily["2026-03-05"]["successful_logins"] == 3
    assert daily["2026-03-05"]["failed_logins"] == 2
    assert daily["2026-03-05"]["blocked_logins"] == 2
    assert body["data"]["totals"] == {"incidents_opened": 5, "incidents_resolved": 2,
                                      "successful_logins": 3, "failed_logins": 2,
                                      "blocked_logins": 2}


def test_trend_treating_incident_time_as_utc_would_move_incident_5(client, seeded,
                                                                   auditor_headers,
                                                                   monkeypatch):
    """With the wrong zone (UTC) incident 5 lands on 6 March, a day after the
    failed and blocked logins that preceded it."""
    monkeypatch.setenv("REPORTS_LOCAL_TZ", "UTC")
    _, body = get(client, auditor_headers, "trends")
    daily = {d["date"]: d for d in body["data"]["daily"]}
    assert daily["2026-03-05"]["incidents_opened"] == 1
    assert daily["2026-03-06"]["incidents_opened"] == 1


def test_trend_with_days_has_one_row_per_day(client, auditor_headers):
    _, body = get(client, auditor_headers, "trends", "days=7")
    assert len(body["data"]["daily"]) in (7, 8)     # partial first and last UTC day


# ---------------------------------------------------------------- assets
def test_most_affected_assets(client, seeded, auditor_headers):
    resp, body = get(client, auditor_headers, "assets")
    assert resp.status_code == 200
    ranking = body["data"]["most_affected_assets"]
    assert [(a["rank"], a["asset_id"], a["incidents"], a["critical_incidents"])
            for a in ranking] == [(1, 1, 3, 2), (2, 2, 1, 0), (3, 3, 1, 0)]
    assert ranking[0]["name"] == "web-01" and ranking[0]["criticality"] == "Critical"
    assert ranking[0]["open_vulnerabilities"] == 1 and ranking[0]["highest_open_cvss"] == 9.8
    assert body["data"]["assets_with_incidents"] == 3


def test_most_affected_assets_limit(client, seeded, auditor_headers):
    _, body = get(client, auditor_headers, "assets", WINDOW + "&limit=1")
    assert [a["asset_id"] for a in body["data"]["most_affected_assets"]] == [1]
    assert body["data"]["limit"] == 1


def test_incidents_without_asset_id_are_not_ranked(client, seeded, auditor_headers):
    conn = shared_db.get_connection()
    conn.execute("UPDATE incidents SET asset_id = NULL")
    conn.commit()
    conn.close()
    _, body = get(client, auditor_headers, "assets")
    assert body["data"]["most_affected_assets"] == []


def test_single_asset(client, seeded, admin_headers):
    resp, body = get(client, admin_headers, "assets/1")
    data = body["data"]
    assert resp.status_code == 200 and data["asset"]["name"] == "web-01"
    assert data["incidents"] == 3
    assert data["severity_distribution"] == {"Low": 0, "Medium": 0, "High": 1, "Critical": 2}
    assert data["time_to_resolve"]["mean_hours"] == 6.0
    assert [i["id"] for i in data["recent_incidents"]] == [5, 2, 1]
    assert data["recent_incidents"][0]["created_at"] == "2026-03-05T23:30:00Z"
    assert data["open_vulnerabilities"] == 1


def test_single_asset_without_incidents(client, seeded, admin_headers):
    _, body = get(client, admin_headers, "assets/3", "from=2025-01-01&to=2025-01-02")
    assert body["data"]["incidents"] == 0 and body["data"]["open_vulnerabilities"] == 1


@pytest.mark.parametrize("asset_id", ["999", "9223372036854775808", "99999999999999999999999"])
def test_unknown_asset_is_404(client, seeded, admin_headers, asset_id):
    resp, body = get(client, admin_headers, f"assets/{asset_id}", "")
    assert resp.status_code == 404 and body["message"] == "Asset not found"


# ---------------------------------------------------------------- access and errors
@pytest.mark.parametrize("path", ["incidents", "trends", "assets", "assets/1"])
def test_roles(client, seeded, admin_headers, analyst_headers, user_headers, path):
    assert get(client, admin_headers, path)[0].status_code == 200
    assert get(client, analyst_headers, path)[0].status_code == 403
    assert get(client, user_headers, path)[0].status_code == 403
    assert client.get(f"/reports/analytics/{path}").status_code == 401


def test_analytics_undecodable_text_is_500(client, seeded, admin_headers):
    conn = shared_db.get_connection()
    conn.execute("UPDATE assets SET name = CAST(X'C9717569706D656E74' AS TEXT) WHERE id = 1")
    conn.commit()
    conn.close()
    resp, body = get(client, admin_headers, "assets")
    assert resp.status_code == 500 and len(body["incident_id"]) == 12


def test_analytics_missing_table_is_503(client, admin_headers):
    conn = shared_db.get_connection()
    conn.execute("DROP TABLE incidents")
    conn.commit()
    conn.close()
    resp, _ = get(client, admin_headers, "incidents")
    assert resp.status_code == 503 and resp.headers["Retry-After"] == "5"
