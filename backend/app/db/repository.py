"""Maps pipeline results to rows and rows back to API schemas. ORM only, no raw SQL."""

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models import (
    AssetRow,
    Evidence,
    Exclusion,
    FindingEvidence,
    FindingRow,
    LookalikeRow,
    Scan,
    ScanSource,
    ServiceRow,
)
from app.schemas.asset import Asset, ExcludedHost
from app.schemas.finding import Finding, RiskFactors
from app.schemas.lookalike import Lookalike
from app.schemas.scan import (
    ScanInput,
    ScanResult,
    ScanStatusResponse,
    ScanSummary,
    SourceStatus,
)
from app.schemas.service import DroppedService, ServiceObservation

_SERVICE_FIELDS = tuple(ServiceObservation.model_fields)
_ASSET_FIELDS = tuple(Asset.model_fields)
_LOOKALIKE_FIELDS = tuple(Lookalike.model_fields)


def save_sources(session: Session, scan_id: str, sources: list[SourceStatus]) -> None:
    session.add_all(ScanSource(scan_id=scan_id, source=s.source, status=s.status, safe_message=s.message)
                    for s in sources)


def _evidence_rows(scan_id: str, payload: ScanInput) -> list[Evidence]:
    rows: dict[str, Evidence] = {}
    groups = (("inventory", payload.inventory), ("certificate", payload.certificate_observations),
              ("service", payload.service_observations))
    for kind, records in groups:
        for r in records:
            rows.setdefault(r.evidence_id, Evidence(scan_id=scan_id, evidence_id=r.evidence_id, source=r.source,
                                                    kind=kind, observed_at=r.observed_at))
    return list(rows.values())


def save_result(session: Session, scan_id: str, payload: ScanInput, result: ScanResult) -> None:
    session.add_all(_evidence_rows(scan_id, payload))
    save_sources(session, scan_id, result.sources)
    session.add_all(AssetRow(scan_id=scan_id, **a.model_dump()) for a in result.assets)
    session.add_all(ServiceRow(scan_id=scan_id, **s.model_dump()) for s in result.services)
    session.add_all(LookalikeRow(scan_id=scan_id, **lk.model_dump()) for lk in result.lookalikes)
    session.add_all(Exclusion(scan_id=scan_id, kind="host", subject=e.hostname, reason=e.reason,
                              evidence=e.evidence) for e in result.excluded_hosts)
    session.add_all(Exclusion(scan_id=scan_id, kind="service", subject=d.hostname, reason=d.reason,
                              evidence=[d.evidence_id]) for d in result.dropped_services)
    for rank, f in enumerate(result.findings):
        factors = f.risk_factors
        row = FindingRow(
            scan_id=scan_id, rank=rank, finding_id=f.finding_id, hostname=f.hostname, port=f.port,
            title=f.title, category=f.category, severity=f.severity, risk_score=f.risk_score,
            impact=factors.impact if factors else None, exposure=factors.exposure if factors else None,
            recency=factors.recency if factors else None, confidence_score=f.confidence_score,
            observed_at=f.observed_at, recommended_action=f.recommended_action,
            needs_review=f.needs_review, needs_review_reason=f.needs_review_reason,
        )
        session.add(row)
        session.flush()
        session.add_all(FindingEvidence(finding_pk=row.id, position=i, evidence_id=e)
                        for i, e in enumerate(f.evidence))


def _pick(row, fields: tuple[str, ...]) -> dict:
    return {name: getattr(row, name) for name in fields}


def list_assets(session: Session, scan_id: str) -> list[Asset]:
    rows = session.scalars(select(AssetRow).where(AssetRow.scan_id == scan_id).order_by(AssetRow.hostname))
    return [Asset(**_pick(r, _ASSET_FIELDS)) for r in rows]


def list_services(session: Session, scan_id: str) -> list[ServiceObservation]:
    rows = session.scalars(select(ServiceRow).where(ServiceRow.scan_id == scan_id).order_by(ServiceRow.id))
    return [ServiceObservation(**_pick(r, _SERVICE_FIELDS)) for r in rows]


def list_lookalikes(session: Session, scan_id: str) -> list[Lookalike]:
    rows = session.scalars(select(LookalikeRow).where(LookalikeRow.scan_id == scan_id).order_by(LookalikeRow.id))
    return [Lookalike(**_pick(r, _LOOKALIKE_FIELDS)) for r in rows]


def list_findings(session: Session, scan_id: str, severity: str | None = None) -> list[Finding]:
    query = select(FindingRow).where(FindingRow.scan_id == scan_id).order_by(FindingRow.rank)
    if severity:
        query = query.where(FindingRow.severity == severity)
    rows = list(session.scalars(query))
    evidence: dict[int, list[str]] = {r.id: [] for r in rows}
    links = select(FindingEvidence).where(FindingEvidence.finding_pk.in_(evidence)).order_by(
        FindingEvidence.finding_pk, FindingEvidence.position)
    for link in session.scalars(links):
        evidence[link.finding_pk].append(link.evidence_id)
    return [_finding(r, evidence[r.id]) for r in rows]


def _finding(r: FindingRow, evidence: list[str]) -> Finding:
    factors = None if r.risk_score is None else RiskFactors(impact=r.impact, exposure=r.exposure, recency=r.recency)
    return Finding(
        finding_id=r.finding_id, hostname=r.hostname, port=r.port, title=r.title, category=r.category,
        severity=r.severity, risk_score=r.risk_score, risk_factors=factors, confidence_score=r.confidence_score,
        evidence=evidence, observed_at=r.observed_at, recommended_action=r.recommended_action,
        needs_review=r.needs_review, needs_review_reason=r.needs_review_reason,
    )


def _count(session: Session, model, scan_id: str) -> int:
    return session.scalar(select(func.count()).select_from(model).where(model.scan_id == scan_id))


def _summary(session: Session, scan_id: str) -> ScanSummary:
    rows = session.execute(select(FindingRow.severity, FindingRow.needs_review)
                           .where(FindingRow.scan_id == scan_id)).all()
    severities = [r.severity for r in rows]
    return ScanSummary(
        assets=_count(session, AssetRow, scan_id),
        services=_count(session, ServiceRow, scan_id),
        lookalikes=_count(session, LookalikeRow, scan_id),
        findings=len(rows),
        high=severities.count("high"), medium=severities.count("medium"), low=severities.count("low"),
        needs_review=sum(r.needs_review for r in rows),
    )


def scan_status(session: Session, scan: Scan) -> ScanStatusResponse:
    sources = session.scalars(select(ScanSource).where(ScanSource.scan_id == scan.id).order_by(ScanSource.id))
    exclusions = list(session.scalars(select(Exclusion).where(Exclusion.scan_id == scan.id).order_by(Exclusion.id)))
    return ScanStatusResponse(
        scan_id=scan.id, target=scan.domain, status=scan.status, data_mode=scan.data_mode, as_of=scan.as_of,
        created_at=scan.created_at, started_at=scan.started_at, finished_at=scan.finished_at,
        error=scan.safe_error,
        sources=[SourceStatus(source=s.source, status=s.status, message=s.safe_message) for s in sources],
        summary=_summary(session, scan.id),
        excluded_hosts=[ExcludedHost(hostname=e.subject, reason=e.reason, evidence=e.evidence)
                        for e in exclusions if e.kind == "host"],
        dropped_services=[DroppedService(evidence_id=e.evidence[0], hostname=e.subject, reason=e.reason)
                          for e in exclusions if e.kind == "service"],
    )
