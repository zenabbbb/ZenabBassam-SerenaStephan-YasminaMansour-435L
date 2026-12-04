"""Tests for the Sprint II entry point playbooks_service/serve.py.

Author: Serena Stephan
Imports serve.py the way gunicorn does (with the secrets in the environment)
and checks that it assembles the app: configuration from the environment,
optimised model, input guard, recommendation endpoint and JSON error handlers.
"""
import importlib
import sys

import pytest

import common.auth as auth
import common.db as shared_db
import playbooks_service.app as playbooks_app
from playbooks_service.sprint2 import optimizations


@pytest.fixture
def serve_module(monkeypatch, tmp_path):
    for name in ("SECRET_KEY", "SERVICE_KEY", "AUDIT_URL"):
        monkeypatch.setattr(auth, name, getattr(auth, name))
    monkeypatch.setattr(shared_db, "DB_PATH", shared_db.DB_PATH)
    monkeypatch.setenv("JWT_SECRET", "j" * 64)
    monkeypatch.setenv("SERVICE_KEY", "service-key")
    monkeypatch.setenv("DB_PATH", str(tmp_path / "data" / "serve.db"))
    sys.modules.pop("playbooks_service.serve", None)
    module = importlib.import_module("playbooks_service.serve")
    yield module
    optimizations.uninstall(playbooks_app)
    sys.modules.pop("playbooks_service.serve", None)


def test_serve_assembles_the_sprint2_app(serve_module):
    app = serve_module.app
    assert app is playbooks_app.app
    assert auth.SECRET_KEY == "j" * 64 and shared_db.DB_PATH.endswith("serve.db")
    assert playbooks_app.PlaybookModel is optimizations.OptimizedPlaybookModel
    assert app.config["PLAYBOOKS_INPUT_GUARD"] is True
    assert "playbook_recommendations" in app.blueprints
    assert app.config["PROPAGATE_EXCEPTIONS"] is False


def test_serve_refuses_to_start_without_secrets(monkeypatch):
    monkeypatch.delenv("JWT_SECRET", raising=False)
    monkeypatch.delenv("SERVICE_KEY", raising=False)
    sys.modules.pop("playbooks_service.serve", None)
    with pytest.raises(SystemExit) as exc:
        importlib.import_module("playbooks_service.serve")
    assert exc.value.code == 78
    sys.modules.pop("playbooks_service.serve", None)
