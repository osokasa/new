from datetime import UTC, datetime

import pytest

from app.core.auth import hash_password
from app.db.models import User
from tests.conftest import login

ENDPOINTS = ["", "/assets", "/services", "/lookalikes", "/findings"]


def _start(client, auth) -> str:
    response = client.post("/api/v1/scans", json={"domain": "omicron.test", "brand_label": "omicron"},
                           headers=auth)
    assert response.status_code == 202
    assert response.json()["status"] == "QUEUED" and response.json()["data_mode"] == "synthetic"
    return response.json()["scan_id"]


def _add_user(client, username="intruder", password="intruder-pass"):
    with client.app.state.session_factory() as session:
        session.add(User(username=username, password_hash=hash_password(password), created_at=datetime.now(UTC)))
        session.commit()
    return login(client, username, password)


@pytest.mark.parametrize("suffix", ENDPOINTS)
def test_other_users_scan_is_indistinguishable_from_missing(client, auth, suffix):
    scan_id = _start(client, auth)
    intruder = _add_user(client)
    theirs = client.get(f"/api/v1/scans/{scan_id}{suffix}", headers=intruder)
    missing = client.get(f"/api/v1/scans/scan-doesnotexist{suffix}", headers=intruder)
    assert theirs.status_code == missing.status_code == 404
    assert theirs.json() == missing.json()
    assert client.get(f"/api/v1/scans/{scan_id}{suffix}", headers=auth).status_code == 200


def test_end_to_end_real_mode_matches_golden(client, auth, golden):
    scan_id = _start(client, auth)
    status = client.get(f"/api/v1/scans/{scan_id}", headers=auth).json()
    assert status["status"] == "COMPLETED"
    assert status["as_of"] == golden["as_of"]
    assert [s["source"] for s in status["sources"]] == [
        "synthetic_inventory", "synthetic_ct", "synthetic_service_export", "offline_generator"]
    assert status["summary"] | {"lookalikes": 0} == {"assets": 2, "services": 2, "lookalikes": 0, "findings": 2,
                                                     "high": 1, "medium": 0, "low": 1, "needs_review": 0}

    assets = client.get(f"/api/v1/scans/{scan_id}/assets", headers=auth).json()
    portal = next(a for a in assets["items"] if a["hostname"] == "portal.omicron.test")
    assert portal == golden["expected"]["asset_example"]
    assert assets["count"] == 2 and assets["data_mode"] == "synthetic"

    findings = client.get(f"/api/v1/scans/{scan_id}/findings", headers=auth).json()["items"]
    for got, want in zip(findings, golden["expected"]["prioritized_service_findings"], strict=True):
        assert {k: got[k] for k in want} == want

    high = client.get(f"/api/v1/scans/{scan_id}/findings?severity=high", headers=auth).json()
    assert [f["risk_score"] for f in high["items"]] == [77]

    lookalikes = client.get(f"/api/v1/scans/{scan_id}/lookalikes", headers=auth).json()["items"]
    assert golden["expected"]["lookalikes_must_include"][0] in lookalikes


def test_mock_mode_has_same_shapes_and_still_needs_auth(make_client, golden):
    real = make_client()
    mock = make_client(data_source="mock")
    real_auth, mock_auth = login(real), login(mock)
    real_id = _start(real, real_auth)
    mock_start = mock.post("/api/v1/scans", json={"domain": "omicron.test"}, headers=mock_auth).json()
    assert mock.get(f"/api/v1/scans/{mock_start['scan_id']}").status_code == 401
    for suffix in ENDPOINTS:
        r = real.get(f"/api/v1/scans/{real_id}{suffix}", headers=real_auth).json()
        m = mock.get(f"/api/v1/scans/{mock_start['scan_id']}{suffix}", headers=mock_auth).json()
        if suffix:
            assert r["items"] == m["items"], suffix
        else:
            ignore = {"scan_id", "created_at", "started_at", "finished_at"}
            assert {k: v for k, v in r.items() if k not in ignore} == {k: v for k, v in m.items() if k not in ignore}


def test_mock_file_is_up_to_date():
    import json

    from app.services.scan_reader import MOCK_PATH
    from scripts.export_mock import build_mock
    assert json.loads(MOCK_PATH.read_text(encoding="utf-8")) == build_mock()
