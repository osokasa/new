from datetime import datetime

from app.schemas.scan import Policy, ScanInput
from app.services.pipeline import run_pipeline


def _run(golden):
    payload = ScanInput(root_domain=golden["root_domain"], **golden["input"])
    as_of = datetime.fromisoformat(golden["as_of"])
    return run_pipeline(payload, as_of=as_of, policy=Policy(**golden["policy"]))


def test_golden_scan(golden, network_guard, clock_guard):
    expected = golden["expected"]
    result = _run(golden)
    data = result.model_dump(mode="json")

    # 1. status and unique subdomains
    assert data["job_status"] == expected["job_status"]
    hostnames = sorted(a["hostname"] for a in data["assets"])
    assert hostnames == expected["unique_subdomains"]

    # 2. foreign SAN and lookalike never become assets; both are reported as excluded
    excluded = {e["hostname"] for e in data["excluded_hosts"]}
    excluded |= {lk["candidate_domain"] for lk in data["lookalikes"]}
    for host in expected["excluded_assets"]:
        assert host not in hostnames
        assert host in excluded
    assert {"hostname": "other.test", "reason": "out_of_scope", "evidence": ["ct-1"]} in data["excluded_hosts"]

    # 3. asset example field by field
    portal = next(a for a in data["assets"] if a["hostname"] == "portal.omicron.test")
    for key, value in expected["asset_example"].items():
        assert portal[key] == value, key

    # 4. service evidence ids
    assert [s["evidence_id"] for s in data["services"]] == expected["service_evidence_ids"]

    # 5. lookalikes include the expected candidate (subset check)
    for wanted in expected["lookalikes_must_include"]:
        match = next(lk for lk in data["lookalikes"] if lk["candidate_domain"] == wanted["candidate_domain"])
        assert match == wanted

    # 6. prioritized findings, in order
    assert len(data["findings"]) == len(expected["prioritized_service_findings"])
    for got, want in zip(data["findings"], expected["prioritized_service_findings"], strict=True):
        for key, value in want.items():
            assert got[key] == value, key

    # 7. offline and clock-free
    assert network_guard.attempts == expected["outbound_request_count"]
    assert clock_guard["count"] == 0


def test_pipeline_is_deterministic(golden):
    assert _run(golden) == _run(golden)
