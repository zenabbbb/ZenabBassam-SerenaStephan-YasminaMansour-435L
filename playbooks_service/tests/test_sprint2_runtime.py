"""Tests for the Sprint II runtime configuration and error handling (Playbooks).

Author: Serena Stephan
Covers serena_shared/service_runtime.py as used by playbooks_service/serve.py,
including the two genuine server-side failures used in the Postman collection:
  500  a valid token whose user no longer exists (FOREIGN KEY on created_by)
  503  the database is locked by another writer for longer than the busy timeout
"""
import sqlite3

import pytest

import common.auth as auth
import common.db as shared_db
from playbooks_service.sprint2 import optimizations
from serena_shared import service_runtime


@pytest.fixture
def restore_globals(monkeypatch):
    for name in ("SECRET_KEY", "SERVICE_KEY", "AUDIT_URL"):
        monkeypatch.setattr(auth, name, getattr(auth, name))
    monkeypatch.setattr(shared_db, "DB_PATH", shared_db.DB_PATH)


def test_configure_from_env_requires_secrets(monkeypatch, restore_globals, capsys):
    monkeypatch.delenv("SERVICE_KEY", raising=False)
    monkeypatch.setenv("JWT_SECRET", "s" * 64)
    with pytest.raises(SystemExit) as exc:
        service_runtime.configure_from_env("Playbooks")
    assert exc.value.code == 78
    assert "missing required environment variable(s): SERVICE_KEY" in capsys.readouterr().err


def test_configure_from_env_injects_values_without_logging_them(monkeypatch, restore_globals,
                                                                tmp_path, capsys):
    monkeypatch.setenv("JWT_SECRET", "s" * 64)
    monkeypatch.setenv("SERVICE_KEY", "internal-key-value")
    monkeypatch.setenv("AUDIT_URL", "http://audit:5003")
    monkeypatch.setenv("DB_PATH", str(tmp_path / "data" / "x.db"))
    service_runtime.configure_from_env("Playbooks")
    assert auth.SECRET_KEY == "s" * 64 and auth.SERVICE_KEY == "internal-key-value"
    assert auth.AUDIT_URL == "http://audit:5003" and shared_db.DB_PATH.endswith("x.db")
    log = capsys.readouterr().err
    assert "[Playbooks] configuration loaded" in log and "JWT_SECRET=<64 chars>" in log
    assert "s" * 64 not in log and "internal-key-value" not in log


def test_unknown_route_404_and_wrong_method_405_are_json(client, admin_headers):
    resp = client.get("/playbook", headers=admin_headers)
    assert resp.status_code == 404 and resp.get_json()["status"] == "error"
    resp = client.patch("/playbooks", headers=admin_headers)
    assert resp.status_code == 405 and resp.is_json


def test_deleted_user_token_is_generic_500(client, valid_playbook):
    from conftest import _headers
    from common.auth import ADMIN
    ghost = _headers(ADMIN, 99, "former.admin")          # valid signature, user 99 not in users
    resp = client.post("/playbooks", json=valid_playbook, headers=ghost)
    body = resp.get_json()
    assert resp.status_code == 500 and len(body["incident_id"]) == 12
    text = resp.get_data(as_text=True)
    assert "FOREIGN KEY" not in text and "IntegrityError" not in text and "Traceback" not in text


def test_deleted_user_token_500_with_optimisations(client, valid_playbook):
    import playbooks_service.app as playbooks_app
    from conftest import _headers
    from common.auth import ADMIN
    optimizations.install(playbooks_app)
    try:
        resp = client.post("/playbooks", json=valid_playbook, headers=_headers(ADMIN, 99, "x"))
        assert resp.status_code == 500                       # not mistaken for a 409 conflict
        # the optimised model rolled back: the next write is not blocked
        resp = client.post("/playbooks", json=valid_playbook, headers=_headers(ADMIN, 1, "admin"))
        assert resp.status_code == 201
    finally:
        optimizations.uninstall(playbooks_app)


def test_database_locked_is_503_with_retry_after(client, seeded, analyst_headers, monkeypatch):
    real = shared_db.get_connection

    def short_timeout():                       # same as Sprint I, but 0.2 s instead of 10 s
        conn = real()
        conn.execute("PRAGMA busy_timeout = 200")
        return conn
    monkeypatch.setattr(shared_db, "get_connection", short_timeout)
    import playbooks_service.models as models
    monkeypatch.setattr(models, "get_connection", short_timeout)

    holder = sqlite3.connect(shared_db.DB_PATH)
    holder.execute("BEGIN IMMEDIATE")                       # another writer holds the lock
    try:
        resp = client.put("/actions/1/status", json={"status": "Completed"},
                          headers=analyst_headers)
    finally:
        holder.rollback()
        holder.close()
    assert resp.status_code == 503 and resp.headers["Retry-After"] == "5"
    assert "database is locked" not in resp.get_data(as_text=True)
    assert len(resp.get_json()["incident_id"]) == 12
