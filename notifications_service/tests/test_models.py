"""Unit tests of the data model and the optimized queries.

Author: Yasmina Mansour
"""
import json
import sqlite3

import pytest

import common.db
from notifications_service.database import init_db
from notifications_service.models import NotificationModel, match_choice
from notifications_service.sprint2 import optimizations
from notifications_service.tests.conftest import add_user


@pytest.fixture
def db(tmp_path, monkeypatch):
    monkeypatch.setattr(common.db, "DB_PATH", str(tmp_path / "model.db"))
    init_db()
    return [add_user(name, "Regular User") for name in ("one", "two")]


def create(user_id, severity="High", kind="Security Alert"):
    return NotificationModel.create(user_id, "Title", "Message", kind,
                                    severity)


@pytest.mark.parametrize("value,expected", [
    ("high", "High"), (" HIGH ", "High"), ("huge", None), (None, None)])
def test_match_choice(value, expected):
    assert match_choice(value, ["High", "Low"]) == expected


def test_create_read_delete(db):
    made = create(db[0])
    assert (made["status"], made["read_at"]) == ("Unread", None)
    read = NotificationModel.mark_read(made["id"])
    assert read["status"] == "Read" and read["read_at"]
    assert NotificationModel.mark_read(made["id"]) == read  # unchanged
    NotificationModel.delete(made["id"])
    assert NotificationModel.get_by_id(made["id"]) is None


def test_unknown_user_violates_foreign_key(db):
    with pytest.raises(sqlite3.IntegrityError):
        create(999)


def test_deleting_a_user_deletes_the_notifications(db):
    made = create(db[0])
    conn = common.db.get_connection()
    conn.execute("DELETE FROM users WHERE id = ?", (db[0],))
    conn.commit()
    conn.close()
    assert NotificationModel.get_by_id(made["id"]) is None


@pytest.mark.parametrize("filters", [
    {}, {"user_id": 1}, {"user_id": 99}, {"severity": "Low"},
    {"status": "Unread"}, {"notification_type": "Threat Alert"},
    {"user_id": 2, "severity": "Low", "status": "Unread"}])
def test_sql_json_matches_sprint1_search(db, filters):
    create(db[0])
    create(db[1], "Low", "Threat Alert")
    create(db[1], "Low")
    NotificationModel.mark_read(1)
    expected = NotificationModel.search(**filters)  # before any index
    optimizations.set_indexes(True)
    count, text = optimizations.notifications_json(**filters)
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
