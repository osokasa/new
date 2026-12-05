import pytest

from tests.conftest import FIXTURE_PATH


@pytest.mark.parametrize("domain", ["https://omicron.test", "192.168.0.1", "localhost", "omicron",
                                    "omicron.test/path", "omi cron.test", "--help", "xn--a.test"])
def test_invalid_domain_is_400(client, auth, domain):
    response = client.post("/api/v1/scans", json={"domain": domain}, headers=auth)
    assert response.status_code == 400
    assert response.json() == {"error": {"code": "invalid_domain",
                                         "message": "Domain must be a bare, valid hostname"}}


@pytest.mark.parametrize("domain", ["evilomicron.test", "example.com", "omicron.test.evil.com"])
def test_out_of_scope_is_403(client, auth, domain):
    response = client.post("/api/v1/scans", json={"domain": domain}, headers=auth)
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "out_of_scope"


@pytest.mark.parametrize("body", [{}, {"domain": "omicron.test", "mode": "active"},
                                  {"domain": "omicron.test", "brand_label": "Bad Label"},
                                  {"domain": "omicron.test", "owner_user_id": 2},
                                  {"domain": "omicron.test", "risk_score": 100},
                                  {"domain": "x" * 301}])
def test_body_validation_is_422_without_echo(client, auth, body):
    response = client.post("/api/v1/scans", json=body, headers=auth)
    assert response.status_code == 422
    error = response.json()["error"]
    assert error["code"] == "validation_error"
    assert "Bad Label" not in error["message"]


def test_invalid_query_and_path_params(client, auth):
    assert client.get("/api/v1/scans/scan-x/findings?severity=critical", headers=auth).status_code == 422
    assert client.get("/api/v1/scans/'%20OR%201=1--", headers=auth).status_code == 422


def test_unknown_route_and_method_use_error_shape(client, auth):
    assert client.get("/api/v1/nope", headers=auth).json()["error"]["code"] == "not_found"
    assert client.delete("/api/v1/health").json()["error"]["code"] == "method_not_allowed"


def test_missing_dataset_ends_failed_with_safe_message(make_client, tmp_path):
    client = make_client(synthetic_dataset_path=tmp_path / "missing.json")
    from tests.conftest import login
    auth = login(client)
    scan_id = client.post("/api/v1/scans", json={"domain": "omicron.test"}, headers=auth).json()["scan_id"]
    body = client.get(f"/api/v1/scans/{scan_id}", headers=auth).json()
    assert body["status"] == "FAILED"
    assert body["error"] == "Synthetic dataset is unavailable"
    assert str(tmp_path) not in str(body)


def test_broken_section_gives_partial(make_client, tmp_path):
    import json
    data = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    data["input"]["service_observations"] = [{"evidence_id": "svc-1", "port": "not-a-port"}]
    path = tmp_path / "broken.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    client = make_client(synthetic_dataset_path=path)
    from tests.conftest import login
    auth = login(client)
    scan_id = client.post("/api/v1/scans", json={"domain": "omicron.test"}, headers=auth).json()["scan_id"]
    body = client.get(f"/api/v1/scans/{scan_id}", headers=auth).json()
    assert body["status"] == "PARTIAL"
    failed = [s for s in body["sources"] if s["status"] == "failed"]
    assert failed == [{"source": "synthetic_service_export", "status": "failed",
                       "message": "Synthetic section could not be parsed"}]
    assert body["summary"]["assets"] == 2 and body["summary"]["findings"] == 0
