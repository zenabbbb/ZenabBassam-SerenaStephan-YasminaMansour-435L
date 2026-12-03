"""Unit tests: business rules, validation and database operations.

Author: Yasmina Mansour
"""
import sqlite3

import pytest

from incidents_service.models import (CATEGORIES, SEVERITIES, STATUS_FLOW,
                                      IncidentModel, match_choice)
from incidents_service.sprint2.analytics import build_report, valid_since
from incidents_service.sprint2.errors import body_problem
from incidents_service.sprint2.optimizations import asset_id_value
from incidents_service.tests.conftest import add_asset, incident_body


@pytest.mark.parametrize("value,expected", [
    ("critical", "Critical"), ("  LOW ", "Low"), ("severe", None), ("", None),
    (None, None),
])
def test_match_choice(value, expected):
    assert match_choice(value, SEVERITIES) == expected


@pytest.mark.parametrize("current,following",
                         list(zip(STATUS_FLOW, STATUS_FLOW[1:] + [None])))
def test_next_status_follows_the_lifecycle(current, following):
    assert IncidentModel.next_status(current) == following


def test_unknown_status_raises():
    with pytest.raises(ValueError):
        IncidentModel.next_status("Reopened")


@pytest.mark.parametrize("endpoint,body,part", [
    ("add_note", [1], "JSON object"), ("add_note", None, "JSON object"),
    ("add_note", {"content": 5}, "content"),
    ("create_incident", incident_body(title=None), "title"),
    ("create_incident", incident_body(affected_asset=["x"]), "affected_asset"),
])
def test_body_problems(endpoint, body, part):
    assert part in body_problem(endpoint, body)


@pytest.mark.parametrize("text,expected", [
    ("7", 7), ("07", None), ("web-01", None), ("-1", None), ("", None),
    (str(2**63), None),
])
def test_asset_id_value(text, expected):
    assert asset_id_value(text) == expected


@pytest.mark.parametrize("text,expected", [
    ("2026-12-03", True), ("2026-02-29", False), ("03-12-2026", False),
    ("2026-1-1", False), ("today", False),
])
def test_valid_since(text, expected):
    assert valid_since(text) is expected


def create(severity="High", category="Phishing Attack", asset="web-01",
           reporter_id=None):
    return IncidentModel.create("t", "d", category, severity, "bob", asset,
                                reporter_id=reporter_id)


@pytest.mark.usefixtures("app")
class TestDatabase:
    def test_new_incident_is_open(self):
        saved = create()
        assert (saved["status"], saved["resolved_at"]) == ("Open", None)

    def test_missing_incident_is_none(self):
        assert IncidentModel.get_by_id(999) is None

    def test_resolved_time_is_stamped_only_when_resolved(self):
        incident_id = create()["id"]
        assert not IncidentModel.update_status(incident_id,
                                               "Mitigated")["resolved_at"]
        assert IncidentModel.update_status(incident_id,
                                           "Resolved")["resolved_at"]

    def test_unknown_reporter_violates_foreign_key(self):
        with pytest.raises(sqlite3.IntegrityError):
            create(reporter_id=12345)

    def test_note_for_unknown_incident_violates_foreign_key(self):
        with pytest.raises(sqlite3.IntegrityError):
            IncidentModel.add_note(999, 1, "x", "text")

    def test_asset_lookup_same_before_and_after(self):
        """Runs on both paths, so both must give these answers."""
        first = add_asset("web-01")
        named_like_first = add_asset(str(first))
        add_asset("web-01")
        expected = {"web-01": first, str(first): first,
                    str(named_like_first): named_like_first,
                    f"0{first}": None, "none": None}
        for text, asset_id in expected.items():
            assert IncidentModel.find_asset_id(text) == asset_id, text

    def test_report_of_empty_database(self):
        report = build_report()
        assert (report["total"], report["average_resolution_hours"]) == (0,
                                                                         None)
        assert set(report["by_severity"]) == set(SEVERITIES)
        assert set(report["by_category"]) == set(CATEGORIES)

    def test_report_counts(self):
        create("High", "Phishing Attack", "web-01")
        create("High", "Data Leakage", "web-01")
        solved = create("Low", "Phishing Attack", "db-01")["id"]
        IncidentModel.update_status(solved, "Resolved")
        report = build_report()
        assert (report["total"], report["unresolved"]) == (3, 2)
        assert report["by_severity"]["High"] == 2
        assert report["by_category"]["Phishing Attack"] == 2
        assert report["top_affected_assets"][0] == {
            "affected_asset": "web-01", "incidents": 2}
        assert report["resolved_count"] == 1
        assert report["average_resolution_hours"] >= 0

    def test_report_since_a_future_date_is_empty(self):
        create()
        assert build_report("2999-01-01")["total"] == 0

    def test_indexes_exist_only_when_optimized(self, optimized):
        import common.db
        conn = common.db.get_connection()
        names = {r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='index'")}
        conn.close()
        assert ({"idx_assets_name", "idx_notes_incident"} <= names) \
            is optimized
