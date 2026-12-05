"""Adapter for the team's run-based demo format (schema_version 1, e.g. xezerpay-demo.json).

Only the latest run is scanned. Earlier runs, `https_responses` and `expected_for_review_only` belong to
change detection (B11) and are not used yet."""

from datetime import datetime

from pydantic import TypeAdapter

from app.schemas.common import UtcDatetime
from app.schemas.lookalike import LookalikeObservation
from app.schemas.scan import CertificateObservation, DnsObservation, ScanInput
from app.schemas.service import ServiceObservation

SOURCES = {"ct": "synthetic_ct", "dns": "synthetic_dns", "service": "synthetic_service_export",
           "brand": "synthetic_brand_monitor"}
WEB_SERVICES = {"http", "https"}
_TIME = TypeAdapter(UtcDatetime)


def _service(item: dict, observed_at: datetime) -> ServiceObservation:
    port, name = int(item["port"]), str(item.get("service") or "")
    # Same PROPOSED v0.2 rule as live data: web on 80/443 is public web; anything else goes to review.
    web = port in (80, 443) and name in WEB_SERVICES
    return ServiceObservation(
        evidence_id=f"svc-{item['hostname']}-{port}", hostname=item["hostname"], port=port,
        protocol=item.get("transport", "tcp"), service_name=name or None,
        service_context="public_web" if web else None, context_basis="standard_port" if web else "unknown",
        exposure_context="external_observation", source=SOURCES["service"], observed_at=observed_at,
        confidence="medium", ip=item.get("ip"),
    )


def parse_runs(raw: dict, domain: str, brand_label: str | None) -> tuple[ScanInput, datetime]:
    run = raw["runs"][-1]
    as_of = _TIME.validate_python(run["observed_at"])
    obs = run["observations"]
    aliases = [str(a).lower() for a in raw.get("brand", {}).get("approved_aliases", [])]

    certificates = [CertificateObservation(evidence_id=c["id"], san_dns=c["dns_names"], source=SOURCES["ct"],
                                           observed_at=as_of) for c in obs.get("ct_issuances", [])]
    dns_a: dict = obs.get("dns_a", {})
    dns = [DnsObservation(evidence_id=f"dns-{host}", hostname=host, addresses=addrs, source=SOURCES["dns"],
                          observed_at=as_of) for host, addrs in dns_a.items()]
    services = [_service(s, as_of) for s in obs.get("services", [])]

    cert_ids_by_name: dict[str, list[str]] = {}
    for cert in certificates:
        for name in cert.san_dns:
            cert_ids_by_name.setdefault(name.lower(), []).append(cert.evidence_id)
    lookalikes = [LookalikeObservation(
        candidate_domain=name, dns_status="resolves" if dns_a.get(name) else "unknown",
        certificate_evidence=cert_ids_by_name.get(name.lower()), source=SOURCES["brand"], observed_at=as_of,
    ) for name in obs.get("brand_candidates", [])]

    payload = ScanInput(root_domain=domain, brand_label=brand_label, approved_aliases=aliases,
                        certificate_observations=certificates, dns_observations=dns,
                        service_observations=services, lookalike_observations=lookalikes)
    return payload, as_of
