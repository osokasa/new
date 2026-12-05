import json
import socket
from datetime import datetime
from pathlib import Path

import pytest

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "synthetic_scan_v0_1.json"

TEST_SECRET = "test-only-secret-value-0123456789abcdef"
DEMO_USER = "analyst"
DEMO_PASS = "demo-pass-for-tests"


class NetworkGuard:
    def __init__(self):
        self.attempts = 0


@pytest.fixture(autouse=True)
def network_guard(monkeypatch):
    """Every test runs with outbound networking blocked; any attempt fails the test."""
    guard = NetworkGuard()

    def blocked(*_args, **_kwargs):
        guard.attempts += 1
        raise OSError("network access is blocked in tests")

    monkeypatch.setattr(socket.socket, "connect", blocked)
    monkeypatch.setattr(socket.socket, "connect_ex", blocked)
    monkeypatch.setattr(socket, "getaddrinfo", blocked)
    monkeypatch.setattr(socket, "create_connection", blocked)
    yield guard
    assert guard.attempts == 0, f"{guard.attempts} outbound network attempt(s)"


@pytest.fixture
def golden() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


@pytest.fixture
def clock_guard(monkeypatch):
    """Replaces `datetime` inside pure pipeline modules so reading the clock is counted and fails."""
    from app.collectors import lookalike
    from app.services import (
        attribution,
        finding_builder,
        normalization,
        pipeline,
        risk_engine,
    )

    reads = {"count": 0}

    class GuardedDatetime(datetime):
        @classmethod
        def now(cls, tz=None):
            reads["count"] += 1
            raise AssertionError("pipeline read the clock")

        utcnow = now
        today = now

    for module in (pipeline, normalization, attribution, risk_engine, finding_builder, lookalike):
        monkeypatch.setattr(module, "datetime", GuardedDatetime, raising=False)
    return reads


def make_settings(**overrides):
    from app.core.config import Settings

    values = dict(database_url="sqlite:///:memory:", jwt_secret=TEST_SECRET, demo_username=DEMO_USER,
                  demo_password=DEMO_PASS, data_source="synthetic", synthetic_dataset_path=FIXTURE_PATH,
                  allowed_root_domains=["omicron.test"])
    return Settings(_env_file=None, **(values | overrides))


@pytest.fixture
def make_client():
    from fastapi.testclient import TestClient

    from app.main import create_app

    clients = []

    def factory(**overrides):
        client = TestClient(create_app(make_settings(**overrides)), raise_server_exceptions=False)
        client.__enter__()
        clients.append(client)
        return client

    yield factory
    for client in clients:
        client.__exit__(None, None, None)


@pytest.fixture
def client(make_client):
    return make_client()


def login(client, username=DEMO_USER, password=DEMO_PASS) -> dict:
    response = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


@pytest.fixture
def auth(client) -> dict:
    return login(client)
