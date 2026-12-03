"""Configuration, circuit breaker, health, analytics and error handling.

Author: Yasmina Mansour
"""
import logging

import jwt
import pytest
import requests

import common.db
from incidents_service.sprint2 import app as sprint2
from incidents_service.sprint2.circuit import (CircuitBreaker,
                                               CircuitOpenError, breaker)
from incidents_service.sprint2.config import ConfigError, load_settings
from incidents_service.tests.conftest import FakeResponse, make_settings

SECRETS = {"JWT_SECRET": "a" * 32, "SERVICE_KEY": "b" * 32}


@pytest.mark.parametrize("env", [
    {}, {"JWT_SECRET": "a" * 32},
    {**SECRETS, "JWT_SECRET": "short"},
    {**SECRETS, "JWT_SECRET_FILE": "/no/such/file"},
    {**SECRETS, "BREAKER_FAILURES": "0"},
    {**SECRETS, "USERS_TIMEOUT": "soon"},
])
def test_unsafe_configuration_is_refused(env):
    with pytest.raises(ConfigError):
        load_settings(env)


def test_secrets_from_files_and_hidden_in_repr(tmp_path):
    secret = tmp_path / "jwt"
    secret.write_text("c" * 40 + "\n", encoding="utf-8")
    settings = load_settings({"JWT_SECRET_FILE": str(secret),
                              "SERVICE_KEY": "b" * 32})
    assert settings.jwt_secret == "c" * 40
    assert "c" * 40 not in repr(settings) and "b" * 32 not in repr(settings)


def test_token_signed_with_source_code_key_is_refused(client):
    token = jwt.encode({"user_id": 1, "role": "Security Administrator"},
                       "change-this-shared-secret", algorithm="HS256")
    response = client.get("/incidents",
                          headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 401


class Clock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


def ok():
    return FakeResponse(200)


def down():
    raise requests.ConnectionError("down")


def trip(circuit, times):
    for _ in range(times):
        with pytest.raises(requests.ConnectionError):
            circuit.call(down)


def test_circuit_opens_after_the_threshold():
    circuit = CircuitBreaker(3, 10, Clock())
    trip(circuit, 2)
    assert circuit.state == "closed"
    trip(circuit, 1)
    assert circuit.state == "open"
    with pytest.raises(CircuitOpenError):
        circuit.call(ok)
    assert (circuit.rejected, circuit.retry_after()) == (1, 10)


def test_success_resets_the_failure_count():
    circuit = CircuitBreaker(3, 10, Clock())
    trip(circuit, 2)
    circuit.call(ok)
    trip(circuit, 2)
    assert circuit.state == "closed"


def test_server_errors_count_but_client_errors_do_not():
    circuit = CircuitBreaker(2, 10, Clock())
    for _ in range(5):
        circuit.call(lambda: FakeResponse(401))
    assert circuit.state == "closed"
    for _ in range(2):
        circuit.call(lambda: FakeResponse(502))
    assert circuit.state == "open"


@pytest.mark.parametrize("trial,state", [(ok, "closed"), (down, "open")])
def test_half_open_trial_decides(trial, state):
    clock = Clock()
    circuit = CircuitBreaker(1, 10, clock)
    trip(circuit, 1)
    clock.now += 10
    try:
        circuit.call(trial)
    except requests.ConnectionError:
        pass
    assert circuit.state == state


def test_only_one_trial_while_half_open():
    clock = Clock()
    circuit = CircuitBreaker(1, 10, clock)
    trip(circuit, 1)
    clock.now += 11

    def second_caller_arrives():
        with pytest.raises(CircuitOpenError):
            circuit.call(ok)
        return FakeResponse(200)

    circuit.call(second_caller_arrives)
    assert circuit.state == "closed"


def assign(client, accounts, incident):
    return client.put(f"/incidents/{incident['id']}/assign",
                      headers=accounts["admin"][1],
                      json={"analyst_id": accounts["analyst"][0]})


def test_open_circuit_stops_calling_users(client, accounts, incident, users):
    users.failure = requests.ConnectionError("down")
    for _ in range(3):
        assert assign(client, accounts, incident).status_code == 503
    response = assign(client, accounts, incident)
    assert response.status_code == 503
    assert users.calls == 3  # the fourth request never left the service
    assert int(response.headers["Retry-After"]) > 0
    status = client.get("/incidents/circuit",
                        headers=accounts["admin"][1]).get_json()
    assert status["circuit"]["state"] == "open"
    assert status["circuit"]["rejected_calls"] == 1


def test_circuit_recovers(client, accounts, incident, users, monkeypatch):
    clock = Clock()
    monkeypatch.setattr(breaker, "_clock", clock)
    users.failure = requests.Timeout("slow")
    for _ in range(3):
        assign(client, accounts, incident)
    users.failure = None
    assert assign(client, accounts, incident).status_code == 503
    clock.now += 11
    assert assign(client, accounts, incident).status_code == 200
    assert breaker.state == "closed"


def test_ready(client):
    response = client.get("/ready")
    assert (response.status_code, response.get_json()["status"]) == (200,
                                                                     "ready")


def test_degraded_when_users_is_down(client, users):
    users.failure = requests.ConnectionError("down")
    response = client.get("/ready")
    assert (response.status_code, response.get_json()["status"]) == (200,
                                                                "degraded")


def test_missing_database_at_startup(tmp_path):
    settings = make_settings(tmp_path,
                             db_path=str(tmp_path / "missing" / "x.db"))
    client = sprint2.create_app(settings).test_client()
    assert client.get("/health").status_code == 200
    response = client.get("/ready")
    assert (response.status_code, response.get_json()["status"]) == (503,
                                                                     "unready")


def test_database_down_is_503_without_details(client, accounts, tmp_path):
    common.db.DB_PATH = str(tmp_path / "missing" / "x.db")
    for path in ("/incidents", "/incidents/1", "/incidents/analytics"):
        response = client.get(path, headers=accounts["admin"][1])
        assert response.status_code == 503, path
        assert response.get_json() == {
            "status": "error", "message": "Service temporarily unavailable"}


def test_analytics_endpoint(client, accounts, incident):
    body = client.get("/incidents/analytics",
                      headers=accounts["analyst"][1]).get_json()
    assert body["analytics"]["total"] == 1
    assert body["analytics"]["by_severity"]["High"] == 1


def test_analytics_bad_date_is_400(client, accounts):
    response = client.get("/incidents/analytics?since=03-12-2026",
                          headers=accounts["admin"][1])
    assert response.status_code == 400


def test_fault_route_hides_internal_detail(tmp_path, caplog):
    client = sprint2.create_app(
        make_settings(tmp_path, fault_demo=True)).test_client()
    with caplog.at_level(logging.ERROR):
        response = client.get("/incidents/_demo/fault")
    assert response.status_code == 500
    assert "Deliberate" not in response.get_data(as_text=True)
    assert response.get_json()["reference"] in caplog.text


def test_fault_route_disabled_by_default(client):
    assert client.get("/incidents/_demo/fault").status_code == 404


def test_unknown_route_is_json(client):
    response = client.get("/nowhere")
    assert (response.status_code, response.get_json()["status"]) == (404,
                                                                     "error")


@pytest.mark.parametrize("name,path", [("users", "/users"),
                                       ("audit", "/logs")])
def test_dependency_uses_environment_secrets(tmp_path, monkeypatch, name,
                                             path):
    import importlib

    from incidents_service.sprint2.dependency import create_app

    module = importlib.import_module(f"{name}_service.app")
    for attribute in ("SECRET_KEY", "SERVICE_KEY"):
        if hasattr(module, attribute):
            monkeypatch.setattr(module, attribute, getattr(module, attribute))
    client = create_app({**SECRETS, "DEPENDENCY": name,
                         "DB_PATH": str(tmp_path / "d.db")}).test_client()
    assert client.get("/health").get_json()["service"] == name
    assert client.get(path).status_code == 401


def test_dependency_name_is_checked():
    from incidents_service.sprint2.dependency import create_app

    with pytest.raises(ValueError):
        create_app({**SECRETS, "DEPENDENCY": "reports"})
