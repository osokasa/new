from app.core.domain import is_in_scope
from app.schemas.asset import Asset, ExcludedHost
from app.services.normalization import Discovery, DiscoveryEvidence


def _ownership(records: list[DiscoveryEvidence]) -> tuple[str, list[str]]:
    inventory = [r.evidence_id for r in records if r.kind == "inventory"]
    if inventory:
        return "confirmed", inventory
    certificate = [r.evidence_id for r in records if r.kind == "certificate"]
    if certificate:
        return "likely", certificate
    # Only seen in DNS: it exists, but nothing ties it to the organization yet.
    return "unverified", [r.evidence_id for r in records]


def _unique(values: list[str]) -> list[str]:
    return list(dict.fromkeys(values))


def build_asset(hostname: str, roots: tuple[str, ...], records: list[DiscoveryEvidence]) -> Asset:
    status, ownership_evidence = _ownership(records)
    dated = [r.observed_at for r in records if r.observed_at is not None]
    return Asset(
        hostname=hostname,
        asset_type="root_domain" if hostname in roots else "subdomain",
        ownership_status=status,
        ownership_evidence=ownership_evidence,
        sources=_unique([r.source for r in records]),
        evidence=_unique([r.evidence_id for r in records]),
        first_seen=min(dated, default=None),
        last_seen=max(dated, default=None),
    )


def attribute(discovery: Discovery, root: str, aliases: tuple[str, ...] = ()) -> tuple[list[Asset], list[ExcludedHost]]:
    """Splits discovered hosts into in-scope assets and excluded hosts (never silently dropped).
    Approved aliases are the organization's other domains, so their hosts are in scope too."""
    assets: list[Asset] = []
    excluded: list[ExcludedHost] = []
    roots = (root, *aliases)
    for hostname, records in discovery.hosts.items():
        if any(is_in_scope(hostname, r) for r in roots):
            assets.append(build_asset(hostname, roots, records))
        else:
            excluded.append(ExcludedHost(hostname=hostname, reason="out_of_scope",
                                         evidence=_unique([r.evidence_id for r in records])))
    for raw, evidence_ids in discovery.invalid.items():
        excluded.append(ExcludedHost(hostname=raw, reason="invalid_hostname", evidence=evidence_ids))
    assets.sort(key=lambda a: a.hostname)
    return assets, excluded
