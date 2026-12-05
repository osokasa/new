"""Exposure data via DNS-over-HTTPS + Shodan InternetDB.

We only read results of scans Shodan already did; we never connect to the target's hosts ourselves."""

import hashlib
import ipaddress

import httpx

from app.schemas.service import DroppedService, ServiceObservation

DNS_URL = "https://dns.google/resolve"
INTERNETDB_URL = "https://internetdb.shodan.io/"
SOURCE = "shodan_internetdb"
WEB_PORTS = {80, 443}


def resolve_ipv4(client: httpx.Client, hostname: str) -> list[str]:
    response = client.get(DNS_URL, params={"name": hostname, "type": "A"}, timeout=8)
    response.raise_for_status()
    answers = response.json().get("Answer") or []
    addresses = []
    for answer in answers:
        if answer.get("type") != 1:
            continue
        try:
            ip = ipaddress.ip_address(answer.get("data", ""))
        except ValueError:
            continue
        # Private/reserved answers are never looked up: nothing internal leaves through us.
        if ip.is_global and str(ip) not in addresses:
            addresses.append(str(ip))
    return addresses


def lookup_ip(client: httpx.Client, ip: str) -> dict | None:
    address = ipaddress.ip_address(ip)  # also guarantees the URL path is just an address
    response = client.get(INTERNETDB_URL + str(address), timeout=8)
    if response.status_code == 404:
        return None
    response.raise_for_status()
    return response.json()


def _evidence_id(hostname: str, ip: str, port: int) -> str:
    digest = hashlib.sha256(f"{hostname}|{ip}|{port}".encode()).hexdigest()[:12]
    return f"idb-{digest}"


def to_observations(hostname: str, ip: str, record: dict) -> tuple[list[ServiceObservation], list[DroppedService]]:
    ports = [p for p in record.get("ports", []) if isinstance(p, int) and 1 <= p <= 65535]
    if "cdn" in (record.get("tags") or []):
        # A CDN edge serves many customers; its open ports say nothing about this organization.
        return [], [DroppedService(evidence_id=_evidence_id(hostname, ip, p), hostname=hostname,
                                   reason="shared_infrastructure") for p in ports]
    vulns = [str(v) for v in (record.get("vulns") or [])][:200]
    observations = []
    for port in ports:
        web = port in WEB_PORTS
        observations.append(ServiceObservation(
            evidence_id=_evidence_id(hostname, ip, port), hostname=hostname, port=port, protocol="tcp",
            # PROPOSED v0.2: 80/443 count as public web (standard_port). Any other port stays
            # unknown and goes to review — a port alone never means "management interface".
            service_context="public_web" if web else None,
            context_basis="standard_port" if web else "unknown",
            exposure_context="external_observation", source=SOURCE, observed_at=None,
            freshness_basis="source_refresh_cycle", confidence="medium", ip=ip, known_vulns=vulns,
        ))
    return observations, []
