"""Unit tests for threat validation rules and the ThreatModel data layer.

Author: Serena Stephan
"""
import sqlite3

import pytest

from threats_service.models import (SEVERITIES, TYPES, ThreatModel, clean_value,
                                    like_pattern, match_choice)


# ---------- match_choice: case-insensitive canonical choice ----------
@pytest.mark.parametrize("raw, expected", [
    ("ip address", "IP Address"), ("  DOMAIN  ", "Domain"),
    ("file hash", "File Hash"), ("Unknown", None), ("", None)])
def test_match_choice_types(raw, expected):
    assert match_choice(raw, TYPES) == expected


@pytest.mark.parametrize("raw, expected", [
    ("critical", "Critical"), ("LOW", "Low"), ("severe", None)])
def test_match_choice_severities(raw, expected):
    assert match_choice(raw, SEVERITIES) == expected


# ---------- clean_value: per-type validation ----------
@pytest.mark.parametrize("value, expected", [
    ("10.0.0.1", "10.0.0.1"), (" 192.168.1.10 ", "192.168.1.10"),
    ("2001:DB8::1", "2001:db8::1")])
def test_clean_value_valid_ip(value, expected):
    assert clean_value("IP Address", value) == (expected, None)


@pytest.mark.parametrize("value", ["256.1.1.1", "10.0.0", "not-an-ip", "1.2.3.4.5"])
def test_clean_value_invalid_ip(value):
    assert clean_value("IP Address", value) == (None, "Invalid IP address format")


def test_clean_value_domain_is_lowercased():
    assert clean_value("Domain", "Evil.Example.COM") == ("evil.example.com", None)


@pytest.mark.parametrize("value", ["-bad.com", "no_tld", "bad-.com", "a..com", "x.c"])
def test_clean_value_invalid_domain(value):
    assert clean_value("Domain", value) == (None, "Invalid domain format")


@pytest.mark.parametrize("length", [32, 40, 64])
def test_clean_value_hash_lengths_md5_sha1_sha256(length):
    value = "A" * length
    assert clean_value("File Hash", value) == ("a" * length, None)


@pytest.mark.parametrize("value", ["a" * 31, "a" * 33, "g" * 32, "a" * 63])
def test_clean_value_invalid_hash(value):
    cleaned, problem = clean_value("File Hash", value)
    assert cleaned is None and problem.startswith("Invalid file hash format")


def test_clean_value_other_boundary_255_ok_256_rejected():
    assert clean_value("Other", "x" * 255) == ("x" * 255, None)
    assert clean_value("Other", "x" * 256) == (
        None, "Threat value is too long (maximum 255 characters)")


def test_clean_value_rejects_non_text_with_exception():
    """clean_value expects text; the API guards this, the helper raises."""
    with pytest.raises(AttributeError):
        clean_value("Other", 12345)


# ---------- like_pattern: wildcard escaping ----------
def test_like_pattern_escapes_wildcards():
    assert like_pattern("50%_off\\") == "%50\\%\\_off\\\\%"


# ---------- ThreatModel against the isolated test database ----------
def test_create_and_get_by_id():
    t = ThreatModel.create("Domain", "bad.example.com", "desc", "Low", "OSINT")
    assert t["id"] == 1 and t["threat_value"] == "bad.example.com"
    assert ThreatModel.get_by_id(t["id"]) == t
    assert len(t["date_added"]) == 19  # YYYY-MM-DD HH:MM:SS


def test_get_by_id_missing_returns_none():
    assert ThreatModel.get_by_id(999) is None


def test_unique_type_value_constraint_raises_integrity_error():
    ThreatModel.create("IP Address", "10.1.1.1", "d", "Low", "s")
    with pytest.raises(sqlite3.IntegrityError):
        ThreatModel.create("IP Address", "10.1.1.1", "other", "High", "s2")


def test_same_value_different_type_is_allowed():
    ThreatModel.create("Other", "10.1.1.1", "d", "Low", "s")
    ThreatModel.create("IP Address", "10.1.1.1", "d", "Low", "s")
    assert len(ThreatModel.get_all()) == 2


def test_find_duplicate():
    ThreatModel.create("Domain", "dup.example.com", "d", "Low", "s")
    assert ThreatModel.find_duplicate("Domain", "dup.example.com")["id"] == 1
    assert ThreatModel.find_duplicate("Other", "dup.example.com") is None


def test_search_combines_filters_and_treats_wildcards_literally():
    ThreatModel.create("Other", "100% evil", "d", "High", "Feed_A")
    ThreatModel.create("Other", "1000 evil", "d", "Low", "FeedXA")
    assert [t["threat_value"] for t in ThreatModel.search(value="100%")] == ["100% evil"]
    assert [t["source"] for t in ThreatModel.search(source="feed_a")] == ["Feed_A"]
    assert ThreatModel.search(threat_type="Other", severity="Low")[0]["threat_value"] == "1000 evil"
    assert len(ThreatModel.search()) == 2


def test_update_only_changes_whitelisted_columns():
    t = ThreatModel.create("Domain", "u.example.com", "old", "Low", "s")
    updated = ThreatModel.update(t["id"], {"description": "new", "threat_value": "hacked.com",
                                           "id": 77})
    assert updated["description"] == "new"
    assert updated["threat_value"] == "u.example.com" and updated["id"] == t["id"]


def test_delete_removes_row():
    t = ThreatModel.create("Domain", "d.example.com", "d", "Low", "s")
    ThreatModel.delete(t["id"])
    assert ThreatModel.get_by_id(t["id"]) is None
