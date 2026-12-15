"""Unit tests: database operations and validation rules.

Author: Zenab Bassam
"""
import sqlite3

import pytest

import common.db
from audit_service.models import SEVERITIES, LogModel
from audit_service.sprint2.errors import body_problem, valid_date, valid_id
from audit_service.tests.conftest import add_user, log_body


@pytest.mark.parametrize("value", [1, 25, 2**63 - 1])
def test_valid_ids(value):
    assert valid_id(value)


@pytest.mark.parametrize("value", [0, -1, 2**63, "1", 1.5, True, None])
def test_invalid_ids(value):
    assert not valid_id(value)


@pytest.mark.parametrize("text,expected", [
    ("2026-12-03", True), ("2024-02-29", True), ("2026-02-29", False),
    ("2026-13-01", False), ("03-12-2026", False), ("20261203", False),
    ("yesterday", False),
])
def test_valid_date(text, expected):
    assert valid_date(text) is expected


@pytest.mark.parametrize("body,part", [
    ([1], "JSON object"), (None, "JSON object"),
    (log_body(action=1), "action"), (log_body(username=["a"]), "username"),
    (log_body(user_id="1"), "user_id"),
])
def test_body_problems(body, part):
    assert part in body_problem(body)


def test_good_body_has_no_problem():
    assert body_problem(log_body(user_id=None, username=None)) is None


def create(action="LOGIN_FAILED", severity="Warning", service="Users",
           user_id=None, username="bob"):
    return LogModel.create(user_id, username, action, "text", severity,
                           service)


@pytest.mark.usefixtures("app")
class TestDatabase:
    def test_create_and_read_back(self):
        saved = LogModel.get_by_id(create())
        assert (saved["action"], saved["severity"]) == ("LOGIN_FAILED",
                                                        "Warning")
        assert saved["timestamp"]

    def test_missing_log_is_none(self):
        assert LogModel.get_by_id(999) is None

    def test_newest_first(self):
        ids = [create() for _ in range(3)]
        assert [r["id"] for r in LogModel.get_all()] == ids[::-1]

    def test_get_by_user(self):
        user = add_user("carol", "Auditor")
        mine = create(user_id=user)
        create()
        assert [r["id"] for r in LogModel.get_by_user(user)] == [mine]

    def test_delete(self):
        log_id = create()
        LogModel.delete(log_id)
        assert LogModel.get_by_id(log_id) is None

    def test_unknown_user_violates_foreign_key(self):
        with pytest.raises(sqlite3.IntegrityError):
            create(user_id=12345)

    def test_action_is_required_by_the_schema(self):
        with pytest.raises(sqlite3.IntegrityError):
            create(action=None)

    def test_deleting_the_user_keeps_the_log(self):
        user = add_user("dave", "Regular User")
        log_id = create(user_id=user)
        conn = common.db.get_connection()
        conn.execute("DELETE FROM users WHERE id=?", (user,))
        conn.commit()
        conn.close()
        assert LogModel.get_by_id(log_id)["user_id"] is None

    @pytest.mark.parametrize("filters,expected", [
        ({}, 2), ({"user": "ali"}, 1), ({"action": "login"}, 1),
        ({"severity": "critical"}, 1), ({"service": "Ass"}, 1),
        ({"date": "1999-01-01"}, 0),
        ({"severity": "Warning", "service": "Assets"}, 0),
        ({"user": "' OR 1=1 --"}, 0),
    ])
    def test_search_filters(self, filters, expected):
        create()
        create(action="ASSET_DELETED", severity="Critical", service="Assets",
               username="alice")
        assert len(LogModel.search(**filters)) == expected

    def test_severities_are_the_four_levels(self):
        assert SEVERITIES == ["Information", "Warning", "Error", "Critical"]
