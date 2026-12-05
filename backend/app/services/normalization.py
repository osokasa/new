from dataclasses import dataclass, field
from datetime import datetime
from typing import Literal

from app.core.domain import MAX_HOSTNAME_LENGTH, normalize_hostname
from app.schemas.scan import ScanInput
from app.schemas.service import DroppedService, ServiceObservation


@dataclass(frozen=True)
class DiscoveryEvidence:
    evidence_id: str
    source: str
    observed_at: datetime | None
    kind: Literal["inventory", "certificate", "dns"]


@dataclass
class Discovery:
    hosts: dict[str, list[DiscoveryEvidence]] = field(default_factory=dict)
    invalid: dict[str, list[str]] = field(default_factory=dict)


def _chronological(evidence: DiscoveryEvidence):
    # Undated evidence sorts last; ties keep input order because sort is stable.
    return (0, evidence.observed_at) if evidence.observed_at else (1,)


def _add(discovery: Discovery, raw: str, evidence: DiscoveryEvidence) -> None:
    host = normalize_hostname(raw)
    if host is None:
        ids = discovery.invalid.setdefault(raw.strip()[:MAX_HOSTNAME_LENGTH], [])
        if evidence.evidence_id not in ids:
            ids.append(evidence.evidence_id)
        return
    records = discovery.hosts.setdefault(host, [])
    if all(r.evidence_id != evidence.evidence_id for r in records):
        records.append(evidence)


def collect_discovery(payload: ScanInput) -> Discovery:
    """Inventory hostnames and every certificate SAN become candidate hostnames with evidence."""
    discovery = Discovery()
    for item in payload.inventory:
        _add(discovery, item.hostname,
             DiscoveryEvidence(item.evidence_id, item.source, item.observed_at, "inventory"))
    for cert in payload.certificate_observations:
        evidence = DiscoveryEvidence(cert.evidence_id, cert.source, cert.observed_at, "certificate")
        for san in cert.san_dns:
            _add(discovery, san, evidence)
    for record in payload.dns_observations:
        _add(discovery, record.hostname,
             DiscoveryEvidence(record.evidence_id, record.source, record.observed_at, "dns"))
    for records in discovery.hosts.values():
        records.sort(key=_chronological)
    return discovery


def _is_newer(candidate: ServiceObservation, current: ServiceObservation) -> bool:
    if candidate.observed_at is None:
        return False
    return current.observed_at is None or candidate.observed_at > current.observed_at


def normalize_services(
    observations: list[ServiceObservation], asset_hosts: set[str]
) -> tuple[list[ServiceObservation], list[DroppedService]]:
    """Keeps one observation per (hostname, port, protocol) — the latest — for in-scope assets only."""
    kept: dict[tuple[str, int, str], ServiceObservation] = {}
    dropped: list[DroppedService] = []
    for obs in observations:
        host = normalize_hostname(obs.hostname)
        if host is None:
            dropped.append(DroppedService(evidence_id=obs.evidence_id,
                                          hostname=obs.hostname[:MAX_HOSTNAME_LENGTH],
                                          reason="invalid_hostname"))
            continue
        if host not in asset_hosts:
            dropped.append(DroppedService(evidence_id=obs.evidence_id, hostname=host,
                                          reason="host_not_an_in_scope_asset"))
            continue
        obs = obs.model_copy(update={"hostname": host})
        key = (host, obs.port, obs.protocol)
        current = kept.get(key)
        if current is None:
            kept[key] = obs
            continue
        if _is_newer(obs, current):
            kept[key] = obs
            loser = current
        else:
            loser = obs
        dropped.append(DroppedService(evidence_id=loser.evidence_id, hostname=host,
                                      reason="duplicate_superseded"))
    return list(kept.values()), dropped
