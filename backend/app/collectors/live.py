"""Live passive collection. Runs only when policy allows outbound requests; every source reports its status."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

import httpx

from app.collectors import crtsh, internetdb
from app.collectors.base import CollectedInput
from app.core.domain import is_in_scope, normalize_hostname
from app.schemas.scan import CertificateObservation, Policy, ScanInput, SourceStatus
from app.schemas.service import DroppedService, ServiceObservation

# Keeps one scan inside a serverless time budget; the rest are still listed as assets.
MAX_PROBED_HOSTS = 40
MAX_IPS_PER_HOST = 2
USER_AGENT = "omicron-easm/0.1 (passive research; no active scanning)"


def build_client() -> httpx.Client:
    return httpx.Client(headers={"User-Agent": USER_AGENT}, follow_redirects=False)


def _hosts_to_probe(certificates: list[CertificateObservation], domain: str) -> list[str]:
    hosts: dict[str, None] = {}
    for cert in certificates:  # newest certificates first, so recently active hosts are probed first
        for name in cert.san_dns:
            host = normalize_hostname(name)
            if host and is_in_scope(host, domain):
                hosts.setdefault(host)
    return list(hosts)


def _probe(client: httpx.Client, host: str) -> tuple[list[ServiceObservation], list[DroppedService], int]:
    """Returns observations, drops and the number of failed lookups for one host."""
    try:
        ips = internetdb.resolve_ipv4(client, host)[:MAX_IPS_PER_HOST]
    except (httpx.HTTPError, ValueError):
        return [], [], 1
    observations, dropped, failures = [], [], 0
    for ip in ips:
        try:
            record = internetdb.lookup_ip(client, ip)
        except (httpx.HTTPError, ValueError):
            failures += 1
            continue
        if record:
            found, refused = internetdb.to_observations(host, ip, record)
            observations += found
            dropped += refused
    return observations, dropped, failures


def collect_live(domain: str, brand_label: str | None, as_of: datetime, policy: Policy,
                 client: httpx.Client) -> CollectedInput:
    if not policy.outbound_requests_allowed:
        statuses = [SourceStatus(source=s, status="disabled_by_policy",
                                 message="OUTBOUND_REQUESTS_ALLOWED is false")
                    for s in (crtsh.SOURCE, internetdb.SOURCE)]
        return CollectedInput(ScanInput(root_domain=domain, brand_label=brand_label, source_statuses=statuses), as_of)

    statuses: list[SourceStatus] = []
    try:
        certificates = crtsh.fetch_certificates(client, domain)
        statuses.append(SourceStatus(source=crtsh.SOURCE, status="success",
                                     message=f"{len(certificates)} certificates"))
    except (httpx.HTTPError, ValueError):
        certificates = []
        statuses.append(SourceStatus(source=crtsh.SOURCE, status="failed",
                                     message="crt.sh did not return usable data"))

    hosts = _hosts_to_probe(certificates, domain)
    probed = hosts[:MAX_PROBED_HOSTS]
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda h: _probe(client, h), probed))
    services = [o for found, _, _ in results for o in found]
    dropped = [d for _, refused, _ in results for d in refused]
    failures = sum(f for _, _, f in results)
    message = f"{len(probed)} of {len(hosts)} hosts checked"
    if failures:
        message += f", {failures} lookups failed"
    all_failed = bool(probed) and failures >= len(probed) and not services
    statuses.append(SourceStatus(source=internetdb.SOURCE, status="failed" if all_failed else "success",
                                 message=message))

    payload = ScanInput(root_domain=domain, brand_label=brand_label, certificate_observations=certificates,
                        service_observations=services, dropped_services=dropped, source_statuses=statuses)
    return CollectedInput(payload, as_of)
