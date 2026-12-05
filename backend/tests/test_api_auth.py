from datetime import UTC, datetime, timedelta

import jwt
import pytest

from tests.conftest import DEMO_PASS, DEMO_USER, TEST_SECRET

PROTECTED = ["/api/v1/scans/scan-x", "/api/v1/scans/scan-x/assets", "/api/v1/scans/scan-x/services",
             "/api/v1/scans/scan-x/lookalikes", "/api/v1/scans/scan-x/findings"]


def test_health_is_public(client):
    assert client.get("/api/v1/health").json() == {"status": "ok"}


def test_login_returns_bearer_token(client):
    body = client.post("/api/v1/auth/login", json={"username": DEMO_USER, "password": DEMO_PASS}).json()
    assert body["token_type"] == "bearer" and body["expires_in"] == 1800
    claims = jwt.decode(body["access_token"], TEST_SECRET, algorithms=["HS256"])
    assert set(claims) == {"sub", "iat", "exp"}


@pytest.mark.parametrize("username, password", [(DEMO_USER, "wrong"), ("nobody", DEMO_PASS)])
def test_bad_credentials_get_the_same_401(client, username, password):
    response = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert response.status_code == 401
    assert response.json() == {"error": {"code": "unauthorized", "message": "Invalid username or password"}}


@pytest.mark.parametrize("path", PROTECTED)
def test_protected_endpoints_require_token(client, path):
    response = client.get(path)
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "unauthorized"


def test_post_scans_requires_token(client):
    assert client.post("/api/v1/scans", json={"domain": "omicron.test"}).status_code == 401


def _token(secret=TEST_SECRET, algorithm="HS256", **claims):
    now = datetime.now(UTC)
    payload = {"sub": "1", "iat": now, "exp": now + timedelta(minutes=5)} | claims
    return jwt.encode(payload, secret, algorithm=algorithm)


@pytest.mark.parametrize("token", [
    "not-a-jwt",
    _token(secret="another-secret-that-is-long-enough-000"),
    _token(exp=datetime.now(UTC) - timedelta(seconds=1)),
    _token(sub="999"),
    _token(sub="abc"),
    _token(algorithm="HS512"),
    jwt.encode({"sub": "1", "exp": 9999999999, "iat": 0}, key=None, algorithm="none"),
])
def test_forged_expired_or_unknown_tokens_rejected(client, token):
    response = client.get(PROTECTED[0], headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 401


def test_demo_ui_is_served_with_strict_csp(client):
    page = client.get("/ui/")
    assert page.status_code == 200 and "Omicron EASM" in page.text
    assert "script-src 'self'" in page.headers["Content-Security-Policy"]
    assert page.headers["X-Content-Type-Options"] == "nosniff"
    assert client.get("/ui/app.js").status_code == 200
    assert client.get("/", follow_redirects=False).headers["location"] == "/ui/"


def test_inline_execution_finishes_before_response(make_client):
    from tests.conftest import login
    client = make_client(scan_execution="inline")
    auth = login(client)
    accepted = client.post("/api/v1/scans", json={"domain": "omicron.test"}, headers=auth).json()
    assert accepted["status"] == "QUEUED"
    assert client.get(f"/api/v1/scans/{accepted['scan_id']}", headers=auth).json()["status"] == "COMPLETED"


def test_hosted_postgres_urls_get_psycopg_driver():
    from app.db.session import _driver_url
    assert _driver_url("postgres://u@h/db") == "postgresql+psycopg://u@h/db"
    assert _driver_url("postgresql://u@h/db") == "postgresql+psycopg://u@h/db"
    assert _driver_url("sqlite:///./x.db") == "sqlite:///./x.db"
