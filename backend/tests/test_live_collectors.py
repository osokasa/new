"""Live collectors are tested with httpx.MockTransport: no socket is ever opened (network_guard enforces it)."""

from datetime import UTC, datetime

import httpx
import pytest

from app.collectors import crtsh, internetdb
from app.collectors.live import collect_live
from app.schemas.scan import Policy
from app.services.pipeline import run_pipeline

AS_OF = datetime(2026, 12, 5, 12, tzinfo=UTC)
ALLOW = Policy(allowed_root_domains=["example.az"], outbound_requests_allowed=True)

CRT_ROWS = [
    {"id": 11, "serial_number": "aa", "not_before": "2026-12-04T10:00:00",
     "name_value": "www.example.az\nexample.az\n*.example.az"},
    {"id": 12, "serial_number": "aa", "not_before": "2026-12-04T10:00:00", "name_value": "www.example.az"},
    {"id": 13, "serial_number": "bb", "not_before": "2026-11-01T10:00:00",
     "name_value": "admin.example.az\nevil-example.az\nother.com"},
    {"id": 14, "serial_number": "cc", "not_before": "2026-10-01T10:00:00", "name_value": "cdn.example.az"},
]
DNS = {"www.example.az": ["93.184.216.34"], "example.az": ["93.184.216.34"],
       "admin.example.az": ["10.0.0.5", "45.33.32.156"], "cdn.example.az": ["104.16.1.1"]}
IDB = {
    "93.184.216.34": {"ports": [443, 22], "tags": [], "vulns": ["CVE-2024-0001"]},
    "45.33.32.156": {"ports": [8443], "tags": [], "vulns": []},
    "104.16.1.1": {"ports": [80, 443, 8080], "tags": ["cdn"], "vulns": []},
}


def _handler(calls, *, crt_status=200, idb_status=200):
    def handle(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        if request.url.host == "crt.sh":
            assert request.url.params["q"] == "%.example.az"
            return httpx.Response(crt_status, json=CRT_ROWS)
        if request.url.host == "dns.google":
            ips = DNS.get(request.url.params["name"], [])
            return httpx.Response(200, json={"Status": 0, "Answer": [{"type": 1, "data": ip} for ip in ips]})
        if request.url.host == "internetdb.shodan.io":
            ip = request.url.path.lstrip("/")
            if idb_status != 200:
                return httpx.Response(idb_status)
            return httpx.Response(200, json=IDB[ip]) if ip in IDB else httpx.Response(404, json={})
        raise AssertionError(f"unexpected host {request.url.host}")
    return handle


def _collect(policy=ALLOW, **kwargs):
    calls: list[str] = []
    with httpx.Client(transport=httpx.MockTransport(_handler(calls, **kwargs))) as client:
        collected = collect_live("example.az", None, AS_OF, policy, client)
    return collected, calls


def test_policy_off_means_no_requests_and_disabled_sources():
    collected, calls = _collect(Policy(allowed_root_domains=["example.az"]))
    assert calls == []
    assert {s.status for s in collected.payload.source_statuses} == {"disabled_by_policy"}


def test_crtsh_parsing_dedupes_by_serial_and_keeps_utc():
    certs = crtsh.parse_certificates(CRT_ROWS)
    assert [c.evidence_id for c in certs] == ["ct-11", "ct-13", "ct-14"]
    assert certs[0].observed_at == datetime(2026, 12, 4, 10, tzinfo=UTC)


def test_end_to_end_live_pipeline():
    collected, calls = _collect()
    result = run_pipeline(collected.payload, as_of=AS_OF, policy=ALLOW)

    hosts = {a.hostname for a in result.assets}
    assert hosts == {"example.az", "www.example.az", "admin.example.az", "cdn.example.az"}
    assert all(a.ownership_status == "likely" for a in result.assets)
    assert {e.hostname for e in result.excluded_hosts} == {"evil-example.az", "other.com"}
    assert not any("10.0.0.5" in c for c in calls)  # private DNS answers are never looked up

    by_port = {(s.hostname, s.port): s for s in result.services}
    assert by_port[("www.example.az", 443)].known_vulns == ["CVE-2024-0001"]
    assert {d.reason for d in result.dropped_services} == {"shared_infrastructure"}

    findings = {(f.hostname, f.port): f for f in result.findings}
    web = findings[("www.example.az", 443)]
    assert (web.risk_score, web.severity, web.risk_factors.recency) == (31, "low", 60)
    admin = findings[("admin.example.az", 8443)]
    assert admin.risk_score is None and admin.needs_review_reason == "unknown_service_context"
    assert result.job_status == "COMPLETED"


def test_crtsh_failure_gives_partial_not_crash():
    collected, _ = _collect(crt_status=503)
    result = run_pipeline(collected.payload, as_of=AS_OF, policy=ALLOW)
    assert result.job_status == "PARTIAL"
    assert result.assets == []
    crt = next(s for s in result.sources if s.source == "crtsh")
    assert crt.status == "failed" and "crt.sh" in crt.message


def test_internetdb_errors_are_counted():
    collected, _ = _collect(idb_status=500)
    status = next(s for s in collected.payload.source_statuses if s.source == "shodan_internetdb")
    assert "lookups failed" in status.message


@pytest.mark.parametrize("ip", ["127.0.0.1", "169.254.169.254", "192.168.1.1"])
def test_non_public_dns_answers_are_ignored(ip):
    def handle(request):
        return httpx.Response(200, json={"Answer": [{"type": 1, "data": ip}, {"type": 5, "data": "x."}]})
    with httpx.Client(transport=httpx.MockTransport(handle)) as client:
        assert internetdb.resolve_ipv4(client, "a.example.az") == []


def test_live_mode_api_respects_policy_and_keeps_test_domains_synthetic(make_client):
    from tests.conftest import login
    client = make_client(data_source="live", allowed_root_domains=["omicron.test", "example.az"],
                         outbound_requests_allowed=False, scan_execution="inline")
    auth = login(client)

    live = client.post("/api/v1/scans", json={"domain": "example.az"}, headers=auth).json()
    assert live["data_mode"] == "live"
    status = client.get(f"/api/v1/scans/{live['scan_id']}", headers=auth).json()
    assert status["status"] == "COMPLETED" and status["data_mode"] == "live"
    assert {s["status"] for s in status["sources"] if s["source"] != "offline_generator"} == {"disabled_by_policy"}
    assert client.get(f"/api/v1/scans/{live['scan_id']}/assets", headers=auth).json()["data_mode"] == "live"

    synthetic = client.post("/api/v1/scans", json={"domain": "omicron.test"}, headers=auth).json()
    assert synthetic["data_mode"] == "synthetic"
    findings = client.get(f"/api/v1/scans/{synthetic['scan_id']}/findings", headers=auth).json()
    assert [f["risk_score"] for f in findings["items"]] == [77, 35]
