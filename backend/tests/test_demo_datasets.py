"""Bundled fictional .test datasets used for the jury demo (no real company is ever scanned)."""

import json

import pytest

from app.collectors.base import CollectorUnavailable
from app.collectors.synthetic import DATASETS_DIR, dataset_paths, load_synthetic, synthetic_roots
from app.core.config import DEFAULT_DATASET
from app.schemas.scan import Policy
from app.services.pipeline import run_pipeline

PATHS = dataset_paths(DEFAULT_DATASET)


def _scan(domain):
    collected = load_synthetic(PATHS, domain, None)
    return run_pipeline(collected.payload, as_of=collected.as_of,
                        policy=Policy(allowed_root_domains=list(synthetic_roots(PATHS))))


def test_registry_lists_only_test_roots():
    assert synthetic_roots(PATHS) == (
        "omicron.test", "lumorabank.test", "selviaclinic.test", "xezerpay.test", "zirvon.test")


def test_xezerpay_team_format_matches_its_review_expectations():
    raw = json.loads((DATASETS_DIR / "xezerpay.json").read_text(encoding="utf-8"))
    expected = raw["expected_for_review_only"]
    result = _scan("xezerpay.test")

    assert len(result.assets) == expected["owned_subdomains_per_run"]
    https = [s for s in result.services if s.service_name == "https"]
    assert len(https) == expected["owned_https_services_per_run"]
    observed = {lk.candidate_domain: lk for lk in result.lookalikes if lk.method == "observed"}
    assert sorted(observed) == expected["external_lookalikes_per_run"]
    destek = observed["xezerpay-destek.test"]
    assert destek.dns_status == "resolves" and destek.certificate_evidence == ["demo-cert-002"]
    assert "xazarpay.test" not in {lk.candidate_domain for lk in result.lookalikes}  # approved alias


def test_lumorabank_covers_every_case():
    result = _scan("lumorabank.test")
    status = {a.hostname: a.ownership_status for a in result.assets}
    assert status["vpn.lumorabank.test"] == "confirmed"
    assert status["dev-admin.lumorabank.test"] == "likely"
    assert status["legacy.lumorabank.test"] == "unverified"
    assert status["pay.lumora-pay.test"] == "likely"  # approved alias is in scope

    scored = [(f.hostname, f.risk_score, f.severity) for f in result.findings if f.risk_score is not None]
    assert scored == [("vpn.lumorabank.test", 77, "high"), ("dev-admin.lumorabank.test", 73, "high"),
                      ("old-admin.lumorabank.test", 65, "medium"), ("www.lumorabank.test", 35, "low"),
                      ("portal.lumorabank.test", 27, "low")]
    assert {f.needs_review_reason for f in result.findings if f.needs_review} == {
        "unknown_service_context", "missing_observed_at", "future_observed_at", "unsupported_exposure_context"}
    assert {e.hostname for e in result.excluded_hosts} == {
        "partner-gateway.vendorcloud.test", "lumorabank-login.test", "www.lumorabank-login.test"}
    assert {(d.evidence_id, d.reason) for d in result.dropped_services} == {
        ("svc-10", "duplicate_superseded"), ("svc-11", "host_not_an_in_scope_asset")}
    lookalikes = {lk.candidate_domain: lk for lk in result.lookalikes}
    assert lookalikes["lumorabank-login.test"].certificate_evidence == ["ct-900"]
    assert "lumora-pay.test" not in lookalikes


def test_selviaclinic_healthcare_scenario():
    result = _scan("selviaclinic.test")
    assert len(result.assets) == 8
    assert [(f.risk_score, f.severity) for f in result.findings if f.risk_score is not None] == [
        (77, "high"), (65, "medium"), (35, "low"), (35, "low"), (31, "low"), (27, "low")]
    review = {(f.hostname, f.needs_review_reason) for f in result.findings if f.needs_review}
    assert review == {("pacs.selviaclinic.test", "unknown_service_context"),
                      ("mail.selviaclinic.test", "unknown_service_context")}
    observed = {lk.candidate_domain: lk for lk in result.lookalikes if lk.method == "observed"}
    assert observed["selviaclinic-randevu.test"].certificate_evidence == ["ct-203"]
    assert "selvia-lab.test" not in observed  # approved alias


def test_zirvon_latest_run_matches_its_review_expectations():
    raw = json.loads((DATASETS_DIR / "zirvon.json").read_text(encoding="utf-8"))
    expected = raw["expected_for_review_only"]
    result = _scan("zirvon.test")
    assert len(result.assets) == expected["owned_subdomains_latest_run"]
    assert len([s for s in result.services if s.service_name == "https"]) == expected["owned_https_services_latest_run"]
    observed = sorted(lk.candidate_domain for lk in result.lookalikes if lk.method == "observed")
    assert observed == expected["external_lookalikes_latest_run"]
    assert next(f for f in result.findings if f.port == 22).needs_review_reason == "unknown_service_context"


def test_unknown_test_domain_has_no_dataset():
    with pytest.raises(CollectorUnavailable):
        load_synthetic(PATHS, "nobody.test", None)


def test_demo_domains_are_scannable_without_env_changes(client, auth):
    assert client.get("/api/v1/demo-targets", headers=auth).json() == {
        "items": ["omicron.test", "lumorabank.test", "selviaclinic.test", "xezerpay.test", "zirvon.test"]}
    for domain in ("lumorabank.test", "selviaclinic.test", "xezerpay.test", "zirvon.test"):
        accepted = client.post("/api/v1/scans", json={"domain": domain}, headers=auth)
        assert accepted.status_code == 202
        status = client.get(f"/api/v1/scans/{accepted.json()['scan_id']}", headers=auth).json()
        assert status["status"] == "COMPLETED" and status["data_mode"] == "synthetic"
    assert client.post("/api/v1/scans", json={"domain": "nobody.test"}, headers=auth).status_code == 403
    assert client.get("/api/v1/demo-targets").status_code == 401
