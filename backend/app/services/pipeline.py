"""Pure scan pipeline: no database, no clock, no network. `as_of` is always injected."""

from datetime import datetime

from app.collectors.lookalike import generate_lookalikes, merge_observed
from app.core.domain import matching_root, normalize_hostname, validate_domain
from app.core.errors import AppError
from app.schemas.scan import Policy, ScanInput, ScanResult, SourceStatus
from app.services.attribution import attribute
from app.services.finding_builder import build_findings
from app.services.normalization import collect_discovery, normalize_services

LOOKALIKE_SOURCE = "offline_generator"


def resolve_target(domain: str, policy: Policy) -> tuple[str, str]:
    """Returns (canonical target, approved root that covers it). Raises 400 / 403."""
    try:
        target = validate_domain(domain)
    except ValueError as exc:
        raise AppError(400, "invalid_domain", "Domain must be a bare, valid hostname") from exc
    root = matching_root(target, policy.allowed_root_domains)
    if root is None:
        raise AppError(403, "out_of_scope", "Domain is not in the approved scope")
    return target, root


def _source_statuses(payload: ScanInput) -> list[SourceStatus]:
    statuses = {s.source: s for s in payload.source_statuses}
    records = [*payload.inventory, *payload.certificate_observations, *payload.dns_observations,
               *payload.service_observations, *payload.lookalike_observations]
    for record in records:
        statuses.setdefault(record.source, SourceStatus(source=record.source, status="success"))
    statuses[LOOKALIKE_SOURCE] = SourceStatus(source=LOOKALIKE_SOURCE, status="success")
    return list(statuses.values())


def run_pipeline(payload: ScanInput, *, as_of: datetime, policy: Policy) -> ScanResult:
    target, approved_root = resolve_target(payload.root_domain, policy)

    aliases = tuple(a for a in (normalize_hostname(x) for x in payload.approved_aliases) if a)
    discovery = collect_discovery(payload)
    assets, excluded = attribute(discovery, target, aliases)
    services, dropped = normalize_services(payload.service_observations, {a.hostname for a in assets})
    findings = build_findings(services, assets, as_of)

    root_label, _, suffix = approved_root.partition(".")
    generated = generate_lookalikes(payload.brand_label or root_label, suffix, approved_root, as_of=as_of)
    lookalikes = merge_observed(generated, payload.lookalike_observations, approved_root, as_of=as_of,
                                owned={approved_root, *aliases, *(a.hostname for a in assets)})

    sources = _source_statuses(payload)
    status = "PARTIAL" if any(s.status == "failed" for s in sources) else "COMPLETED"
    return ScanResult(
        job_status=status, root_domain=target, as_of=as_of, sources=sources,
        assets=assets, excluded_hosts=excluded, services=services,
        dropped_services=[*payload.dropped_services, *dropped],
        lookalikes=lookalikes, findings=findings,
    )
