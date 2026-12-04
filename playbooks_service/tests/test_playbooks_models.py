"""Unit tests for the Sprint I Playbooks data layer and helpers.

Author: Serena Stephan
Covers playbooks_service/models.py, database.py and app.to_int directly,
without HTTP, against an isolated temporary database (see conftest.py).
"""
import sqlite3

import pytest

import common.db as shared_db
from playbooks_service.app import to_int
from playbooks_service.database import init_db
from playbooks_service.models import SEVERITIES, STATUSES, PlaybookModel, match_choice


def make(name="Phishing Response", category="Phishing", severity="High", created_by=1):
    return PlaybookModel.create(name, "description", category, severity, created_by)


# ---- helpers ------------------------------------------------------------------
@pytest.mark.parametrize("value, expected", [
    ("high", "High"), ("  CRITICAL ", "Critical"), ("Low", "Low"), ("medium", "Medium"),
    ("urgent", None), ("", None), (None, None), (3, None)])
def test_match_choice_severity(value, expected):
    assert match_choice(value, SEVERITIES) == expected


@pytest.mark.parametrize("value, expected", [
    ("in progress", "In Progress"), ("COMPLETED", "Completed"), ("done", None)])
def test_match_choice_status(value, expected):
    assert match_choice(value, STATUSES) == expected


@pytest.mark.parametrize("value, expected", [
    (5, 5), ("7", 7), (" 12 ", 12), (True, None), (False, None), ("abc", None),
    ("-3", None), (2.5, None), (None, None), ([1], None)])
def test_to_int(value, expected):
    assert to_int(value) == expected


def test_to_int_sprint1_crash_on_superscript_digit():
    """Documents Sprint I bug B1: '²'.isdigit() is True but int('²') fails."""
    with pytest.raises(ValueError):
        to_int("²")


# ---- schema -------------------------------------------------------------------
def test_init_db_is_idempotent_and_creates_tables():
    init_db()
    conn = shared_db.get_connection()
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    conn.close()
    assert {"playbooks", "response_actions", "users"} <= tables


# ---- playbooks ----------------------------------------------------------------
def test_create_returns_stored_row():
    pb = make()
    assert pb["id"] == 1 and pb["name"] == "Phishing Response"
    assert pb["severity"] == "High" and pb["created_by"] == 1
    assert len(pb["creation_date"]) == 19


def test_get_by_id_and_missing():
    pb = make()
    assert PlaybookModel.get_by_id(pb["id"]) == pb
    assert PlaybookModel.get_by_id(999) is None


def test_find_by_name_is_case_insensitive():
    make("Malware Containment")
    assert PlaybookModel.find_by_name("malware containment")["id"] == 1
    assert PlaybookModel.find_by_name("Other") is None


def test_unique_name_enforced_by_database():
    make("Same")
    with pytest.raises(sqlite3.IntegrityError):
        make("Same")


def test_created_by_must_reference_an_existing_user():
    with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY"):
        make(created_by=999)


def test_get_all_ordered_by_id():
    for n in ("A", "B", "C"):
        make(n)
    assert [p["name"] for p in PlaybookModel.get_all()] == ["A", "B", "C"]


# ---- actions ------------------------------------------------------------------
def test_add_action_and_get_actions_in_step_order():
    pb = make()
    PlaybookModel.add_action(pb["id"], "second", 2, None)
    first = PlaybookModel.add_action(pb["id"], "first", 1, 2)
    assert first["status"] == "Pending" and first["assigned_user_id"] == 2
    assert [a["description"] for a in PlaybookModel.get_actions(pb["id"])] == ["first", "second"]


def test_next_step_and_step_exists():
    pb = make()
    assert PlaybookModel.next_step(pb["id"]) == 1
    PlaybookModel.add_action(pb["id"], "a", 4, None)
    assert PlaybookModel.next_step(pb["id"]) == 5
    assert PlaybookModel.step_exists(pb["id"], 4)
    assert not PlaybookModel.step_exists(pb["id"], 1)


def test_unique_step_per_playbook():
    pb, other = make("A"), make("B")
    PlaybookModel.add_action(pb["id"], "a", 1, None)
    PlaybookModel.add_action(other["id"], "a", 1, None)       # same step, other playbook: fine
    with pytest.raises(sqlite3.IntegrityError):
        PlaybookModel.add_action(pb["id"], "b", 1, None)


def test_user_exists():
    assert PlaybookModel.user_exists(2)
    assert not PlaybookModel.user_exists(999)


def test_update_action_status_sets_and_clears_completion_date():
    pb = make()
    action = PlaybookModel.add_action(pb["id"], "a", 1, None)
    done = PlaybookModel.update_action_status(action["id"], "Completed")
    assert done["status"] == "Completed" and done["completion_date"]
    again = PlaybookModel.update_action_status(action["id"], "In Progress")
    assert again["completion_date"] is None
    assert PlaybookModel.get_action(999) is None


def test_delete_cascades_to_actions():
    pb = make()
    PlaybookModel.add_action(pb["id"], "a", 1, None)
    PlaybookModel.delete(pb["id"])
    assert PlaybookModel.get_by_id(pb["id"]) is None
    assert PlaybookModel.get_actions(pb["id"]) == []
