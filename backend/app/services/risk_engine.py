"""Every scoring rule and table for v0.1 lives here (Simral's rule). Nothing else computes risk."""

from dataclasses import dataclass
from datetime import datetime, timedelta

from app.schemas.finding import NeedsReviewReason, RiskFactors
from app.schemas.service import ServiceObservation

SCORED_EXPOSURE_CONTEXT = "external_observation"


@dataclass(frozen=True)
class FindingText:
    category: str
    title: str
    recommended_action: str


@dataclass(frozen=True)
class ContextRule:
    impact: int
    exposure: int
    text: FindingText


CONTEXT_RULES: dict[str, ContextRule] = {
    "management_interface": ContextRule(80, 70, FindingText(
        "management_exposure",
        "İdarəetmə interfeysi müşahidəsi",
        "Şəbəkə sahibi xarici girişin biznes ehtiyacını və giriş siyasətini yoxlasın.",
    )),
    "public_web": ContextRule(20, 30, FindingText(
        "public_web_observation",
        "İctimai veb xidmət müşahidəsi",
        "Veb xidmətini inventarda saxla və sahibini qeyd et.",
    )),
}

# PROPOSED (needs Simral's approval): text for observations whose context cannot be scored.
UNCLASSIFIED_TEXT = FindingText(
    "unclassified_service_observation",
    "Təsnif olunmamış xidmət müşahidəsi",
    "Analitik xidmətin kontekstini və sahibini əl ilə yoxlasın.",
)

CONFIDENCE_SCORES = {"low": 30, "medium": 60, "high": 90}

# PROPOSED v0.2 (Simral): an undated observation from a source with a known refresh cycle
# (InternetDB is refreshed about weekly) gets a conservative recency instead of being unscored.
REFRESH_CYCLE_RECENCY = 60


def risk_score(impact: int, exposure: int, recency: int) -> int:
    # Integer arithmetic: .5 always rounds up (Python's round() would round half to even).
    return (50 * impact + 30 * exposure + 20 * recency + 50) // 100


def severity(score: int) -> str:
    return "high" if score >= 70 else "medium" if score >= 40 else "low"


def recency_value(as_of: datetime, observed_at: datetime | None) -> int | None:
    if observed_at is None:
        return None
    age = as_of - observed_at
    if age.total_seconds() < 0:
        return None
    if age <= timedelta(hours=24):
        return 80
    if age <= timedelta(days=7):
        return 60
    if age <= timedelta(days=30):
        return 40
    return 20


def confidence_score(confidence: str | None) -> int | None:
    return CONFIDENCE_SCORES.get(confidence) if confidence else None


@dataclass(frozen=True)
class Assessment:
    text: FindingText
    risk_score: int | None
    severity: str | None
    risk_factors: RiskFactors | None
    needs_review_reason: NeedsReviewReason | None


def _unscored(text: FindingText, reason: NeedsReviewReason) -> Assessment:
    return Assessment(text, None, None, None, reason)


def assess(service: ServiceObservation, as_of: datetime) -> Assessment:
    """Scores only known contexts from external observation. The port is never used:
    8443 alone does not make something a management interface."""
    rule = CONTEXT_RULES.get(service.service_context or "")
    text = rule.text if rule else UNCLASSIFIED_TEXT
    if service.exposure_context != SCORED_EXPOSURE_CONTEXT:
        return _unscored(text, "unsupported_exposure_context")
    if rule is None:
        return _unscored(text, "unknown_service_context")
    if service.observed_at is None and service.freshness_basis == "source_refresh_cycle":
        recency = REFRESH_CYCLE_RECENCY
    elif service.observed_at is None:
        return _unscored(text, "missing_observed_at")
    else:
        recency = recency_value(as_of, service.observed_at)
    if recency is None:
        return _unscored(text, "future_observed_at")
    score = risk_score(rule.impact, rule.exposure, recency)
    factors = RiskFactors(impact=rule.impact, exposure=rule.exposure, recency=recency)
    return Assessment(rule.text, score, severity(score), factors, None)
