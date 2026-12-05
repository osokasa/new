from datetime import UTC, datetime

from app.schemas.scan import ScanInput
from app.schemas.service import ServiceObservation
from app.services.attribution import attribute
from app.services.normalization import collect_discovery, normalize_services


def _payload(**kwargs) -> ScanInput:
    return ScanInput(root_domain="omicron.test", **kwargs)


def test_uppercase_san_merges_with_inventory_and_wildcard_is_stripped():
    payload = _payload(
        inventory=[{"evidence_id": "inv-1", "hostname": "portal.omicron.test", "source": "inv",
                    "observed_at": "2026-12-05T07:00:00Z"}],
        certificate_observations=[{"evidence_id": "ct-1", "source": "ct", "observed_at": "2026-12-05T07:15:00Z",
                                   "san_dns": ["PORTAL.OMICRON.TEST", "*.api.omicron.test", "portal.omicron.test."]}],
    )
    discovery = collect_discovery(payload)
    assert list(discovery.hosts) == ["portal.omicron.test", "api.omicron.test"]
    assert [e.evidence_id for e in discovery.hosts["portal.omicron.test"]] == ["inv-1", "ct-1"]


def test_ownership_levels_and_exclusions():
    payload = _payload(
        inventory=[{"evidence_id": "inv-1", "hostname": "portal.omicron.test", "source": "inv"}],
        certificate_observations=[{"evidence_id": "ct-1", "source": "ct",
                                   "san_dns": ["new.omicron.test", "other.test", "evilomicron.test", "bad_host!"]}],
    )
    assets, excluded = attribute(collect_discovery(payload), "omicron.test")
    by_host = {a.hostname: a for a in assets}
    assert by_host["portal.omicron.test"].ownership_status == "confirmed"
    assert by_host["new.omicron.test"].ownership_status == "likely"
    assert by_host["new.omicron.test"].ownership_evidence == ["ct-1"]
    assert by_host["portal.omicron.test"].first_seen is None
    reasons = {e.hostname: e.reason for e in excluded}
    assert reasons == {"other.test": "out_of_scope", "evilomicron.test": "out_of_scope",
                       "bad_host!": "invalid_hostname"}


def _svc(evidence_id, hostname="ops.omicron.test", observed_at="2026-12-05T07:00:00Z", port=8443):
    return ServiceObservation(evidence_id=evidence_id, hostname=hostname, port=port, protocol="tcp",
                              source="svc", observed_at=observed_at)


def test_services_deduped_keeping_latest_and_foreign_hosts_dropped():
    services, dropped = normalize_services(
        [_svc("svc-1"), _svc("svc-2", observed_at="2026-12-05T07:30:00Z"), _svc("svc-3", observed_at=None),
         _svc("svc-4", hostname="other.test"), _svc("svc-5", hostname="OPS.omicron.test", port=443)],
        {"ops.omicron.test"},
    )
    assert [s.evidence_id for s in services] == ["svc-2", "svc-5"]
    assert services[1].hostname == "ops.omicron.test"
    assert services[0].observed_at == datetime(2026, 12, 5, 7, 30, tzinfo=UTC)
    assert {(d.evidence_id, d.reason) for d in dropped} == {
        ("svc-1", "duplicate_superseded"), ("svc-3", "duplicate_superseded"),
        ("svc-4", "host_not_an_in_scope_asset"),
    }
