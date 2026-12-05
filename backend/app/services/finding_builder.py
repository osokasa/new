from datetime import datetime

from app.schemas.asset import Asset
from app.schemas.finding import Finding
from app.schemas.service import ServiceObservation
from app.services.risk_engine import assess, confidence_score


def build_finding(service: ServiceObservation, asset: Asset, as_of: datetime) -> Finding:
    result = assess(service, as_of)
    return Finding(
        finding_id=f"fnd-{service.evidence_id}",
        hostname=service.hostname,
        port=service.port,
        title=result.text.title,
        category=result.text.category,
        severity=result.severity,
        risk_score=result.risk_score,
        risk_factors=result.risk_factors,
        confidence_score=confidence_score(service.confidence),
        # Why we own it + what was observed; not the asset's full discovery history.
        evidence=[*asset.ownership_evidence, service.evidence_id],
        observed_at=service.observed_at,
        recommended_action=result.text.recommended_action,
        needs_review=result.needs_review_reason is not None,
        needs_review_reason=result.needs_review_reason,
    )


def _priority(finding: Finding):
    # Highest score first; unscored (needs review) last; stable for equal scores.
    return (finding.risk_score is None, -(finding.risk_score or 0))


def build_findings(services: list[ServiceObservation], assets: list[Asset], as_of: datetime) -> list[Finding]:
    by_host = {a.hostname: a for a in assets}
    findings = [build_finding(s, by_host[s.hostname], as_of) for s in services if s.hostname in by_host]
    return sorted(findings, key=_priority)
