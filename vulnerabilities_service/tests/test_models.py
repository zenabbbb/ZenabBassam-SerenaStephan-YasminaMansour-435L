"""Unit tests of the data model, validators and optimized queries.

Author: Yasmina Mansour
"""
import json

import pytest

import common.db
from vulnerabilities_service.database import init_db
from vulnerabilities_service.models import (STATUS_FLOW, VulnerabilityModel,
                                            match_choice, parse_cvss,
                                            valid_cve, valid_date)
from vulnerabilities_service.sprint2 import optimizations
from vulnerabilities_service.tests.conftest import add_asset


@pytest.fixture
def db(tmp_path, monkeypatch):
    monkeypatch.setattr(common.db, "DB_PATH", str(tmp_path / "model.db"))
    init_db()


def create(asset="web-01", severity="High", cve="cve-2026-0001"):
    return VulnerabilityModel.create("Title", "Description", cve, 7.5,
                                     severity, asset, "Scanner")


@pytest.mark.parametrize("value,expected", [
    ("high", "High"), (" CRITICAL ", "Critical"), ("huge", None), (None, None)])
def test_match_choice(value, expected):
    assert match_choice(value, ["High", "Critical"]) == expected


@pytest.mark.parametrize("value,ok", [
    ("CVE-2026-1234", True), ("cve-2026-123456", True),
    ("CVE-26-1234", False), ("CVE-2026-12", False), ("", False)])
def test_valid_cve(value, ok):
    assert valid_cve(value) is ok


@pytest.mark.parametrize("value,score", [
    (0, 0.0), ("9.8", 9.8), (10, 10.0), (10.1, None), (-1, None),
    ("high", None), (None, None), (True, None), ("nan", None)])
def test_parse_cvss(value, score):
    assert parse_cvss(value) == score


@pytest.mark.parametrize("value,ok", [
    ("2026-12-03", True), ("2026-02-30", False), ("03/12/2026", False)])
def test_valid_date(value, ok):
    assert valid_date(value) is ok


def test_status_flow():
    assert [VulnerabilityModel.next_status(s) for s in STATUS_FLOW] == (
        STATUS_FLOW[1:] + [None])


def test_create_read_update_delete(db):
    asset = add_asset("web-01")
    made = create()
    assert (made["cve_id"], made["status"], made["asset_id"]) == (
        "CVE-2026-0001", "Open", asset)
    changed = VulnerabilityModel.update(
        made["id"], {"severity": "Low", "title": "not allowed"})
    assert (changed["severity"], changed["title"]) == ("Low", "Title")
    VulnerabilityModel.delete(made["id"])
    assert VulnerabilityModel.get_by_id(made["id"]) is None


@pytest.mark.parametrize("text", ["web-01", "1", "2", "07", "missing",
                                  "9" * 30, "١"])
def test_indexed_asset_lookup_matches_sprint1(db, text):
    add_asset("web-01")
    add_asset("1")      # a name that looks like another asset's id
    add_asset("web-01")
    expected = VulnerabilityModel.find_asset_id(text)  # before any index
    optimizations.set_indexes(True)
    assert optimizations.find_asset_id_indexed(text) == expected


@pytest.mark.parametrize("filters", [
    {}, {"severity": "High"}, {"status": "Open"}, {"cve": "0002"},
    {"asset": "db"}, {"severity": "Low", "asset": "web"},
    {"cve": "9999"}])
def test_sql_json_matches_sprint1_search(db, filters):
    create()
    create("db-01", "Low", "CVE-2026-0002")
    create("web-02", "Low", "CVE-2025-0002")
    optimizations.set_indexes(True)
    count, text = optimizations.vulnerabilities_json(**filters)
    expected = VulnerabilityModel.search(**filters)
    assert json.loads(text) == expected
    assert count == len(expected)


def test_indexes_are_created_and_dropped(db):
    def names():
        conn = common.db.get_connection()
        rows = conn.execute("SELECT name FROM sqlite_master WHERE type='index'")
        found = {row["name"] for row in rows}
        conn.close()
        return found

    optimizations.set_indexes(True)
    assert set(optimizations.INDEXES) <= names()
    optimizations.set_indexes(False)
    assert not set(optimizations.INDEXES) & names()


def test_old_table_gets_the_asset_column(tmp_path, monkeypatch):
    monkeypatch.setattr(common.db, "DB_PATH", str(tmp_path / "old.db"))
    conn = common.db.get_connection()
    conn.execute("CREATE TABLE vulnerabilities (id INTEGER PRIMARY KEY)")
    conn.commit()
    conn.close()
    init_db()
    conn = common.db.get_connection()
    columns = [r["name"] for r in
               conn.execute("PRAGMA table_info(vulnerabilities)")]
    conn.close()
    assert "asset_id" in columns
