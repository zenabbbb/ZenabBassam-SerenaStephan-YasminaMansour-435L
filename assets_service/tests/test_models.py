"""Unit tests: validation rules and database operations.

Author: Zenab Bassam
"""
import sqlite3

import pytest

import common.db
from assets_service.models import (ASSET_TYPES, CRITICALITY, STATUSES,
                                   AssetModel, match_choice, valid_ip)
from assets_service.tests.conftest import add_user


@pytest.mark.parametrize("value", ["10.0.0.1", "0.0.0.0", "255.255.255.255",
                                   "::1", "2001:db8::10"])
def test_valid_ip_addresses(value):
    assert valid_ip(value)


@pytest.mark.parametrize("value", ["256.0.0.1", "10.0.0", "10.0.0.1/24",
                                   "server01", "", None])
def test_invalid_ip_addresses(value):
    assert not valid_ip(value)


@pytest.mark.parametrize("value,choices,expected", [
    ("server", ASSET_TYPES, "Server"),
    ("  CRITICAL ", CRITICALITY, "Critical"),
    ("under maintenance", STATUSES, "Under Maintenance"),
    ("Router", ASSET_TYPES, None),
    ("", CRITICALITY, None),
])
def test_match_choice(value, choices, expected):
    assert match_choice(value, choices) == expected


def create(name="DB01", asset_type="Database", ip="10.0.0.5",
           department="Finance", criticality="Critical", owner_id=None):
    return AssetModel.create(name, asset_type, ip, department, "Test owner",
                             criticality, owner_id=owner_id)


@pytest.mark.usefixtures("app")
class TestDatabase:
    def test_create_and_read_back(self):
        saved = AssetModel.get_by_id(create())
        assert (saved["name"], saved["status"]) == ("DB01", "Active")

    def test_missing_asset_is_none(self):
        assert AssetModel.get_by_id(999) is None

    def test_get_all_is_ordered_by_id(self):
        ids = [create(name=f"a{i}") for i in range(3)]
        assert [a["id"] for a in AssetModel.get_all()] == ids

    def test_update_ignores_fields_outside_the_whitelist(self):
        asset_id = create()
        AssetModel.update(asset_id, {"ip_address": "1.1.1.1", "id": 99})
        assert AssetModel.get_by_id(asset_id)["ip_address"] == "10.0.0.5"

    def test_update_changes_allowed_field(self):
        asset_id = create()
        AssetModel.update(asset_id, {"status": "Inactive"})
        assert AssetModel.get_by_id(asset_id)["status"] == "Inactive"

    def test_delete(self):
        asset_id = create()
        AssetModel.delete(asset_id)
        assert AssetModel.get_by_id(asset_id) is None

    def test_unknown_owner_violates_foreign_key(self):
        with pytest.raises(sqlite3.IntegrityError):
            create(owner_id=12345)

    def test_name_is_required_by_the_schema(self):
        with pytest.raises(sqlite3.IntegrityError):
            create(name=None)

    def test_deleting_the_owner_keeps_the_asset(self):
        owner = add_user("owner", "Regular User")
        asset_id = create(owner_id=owner)
        conn = common.db.get_connection()
        conn.execute("DELETE FROM users WHERE id=?", (owner,))
        conn.commit()
        conn.close()
        assert AssetModel.get_by_id(asset_id)["owner_id"] is None

    @pytest.mark.parametrize("filters,expected", [
        ({}, 2),
        ({"name": "DB"}, 1),
        ({"asset_type": "server"}, 1),
        ({"ip_address": "192.168"}, 1),
        ({"department": "Fin"}, 1),
        ({"criticality": "low"}, 1),
        ({"asset_type": "Server", "criticality": "Critical"}, 0),
        ({"name": "' OR 1=1 --"}, 0),
    ])
    def test_search_filters(self, filters, expected):
        create()
        create(name="WEB01", asset_type="Server", ip="192.168.1.2",
               department="IT", criticality="Low")
        assert len(AssetModel.search(**filters)) == expected
