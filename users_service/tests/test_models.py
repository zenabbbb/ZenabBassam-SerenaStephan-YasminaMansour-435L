"""Unit tests for validation rules and database operations.

Author: Zenab Bassam
"""
import sqlite3

import pytest

from users_service.models import UserModel


@pytest.mark.parametrize("email,valid", [
    ("a@b.co", True), ("a@b", False), ("a b@c.com", False),
    ("", False), (None, False),
])
def test_valid_email(email, valid):
    assert UserModel.valid_email(email) is valid


@pytest.mark.parametrize("password,valid", [
    ("abcdef12", True), ("abcde12", False), ("abcdefgh", False),
    ("12345678", False), (12345678, False),
])
def test_valid_password_boundaries(password, valid):
    assert UserModel.valid_password(password) is valid


@pytest.fixture
def user_id(app):
    return UserModel.create("Bob", "bob", "bob@example.com", "Secret123",
                            "IT", "Regular User")


def test_password_is_stored_hashed(user_id):
    row = UserModel.get_by_id(user_id)
    assert row["password_hash"] != "Secret123"
    assert UserModel.check_password(row, "Secret123")
    assert not UserModel.check_password(row, "secret123")


def test_duplicate_username_raises(user_id):
    with pytest.raises(sqlite3.IntegrityError):
        UserModel.create("Bob 2", "bob", "other@example.com", "Secret123",
                         "IT", "Regular User")


def test_update_ignores_unknown_columns(user_id):
    UserModel.update(user_id, {"password_hash": "hacked"})
    assert UserModel.get_by_id(user_id)["password_hash"] != "hacked"


def test_delete_removes_row(user_id):
    UserModel.delete(user_id)
    assert UserModel.get_by_id(user_id) is None


def test_sql_injection_text_is_only_data(user_id):
    assert UserModel.get_by_username("' OR '1'='1") is None
