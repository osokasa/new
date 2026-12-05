from typing import Literal

from pydantic import BaseModel

from app.schemas.common import Severity, UtcDatetime

NeedsReviewReason = Literal[
    "unknown_service_context",
    "missing_observed_at",
    "future_observed_at",
    "unsupported_exposure_context",
]


class RiskFactors(BaseModel):
    impact: int
    exposure: int
    recency: int


class Finding(BaseModel):
    finding_id: str
    hostname: str
    port: int
    title: str
    category: str
    severity: Severity | None
    risk_score: int | None
    risk_factors: RiskFactors | None
    confidence_score: int | None
    evidence: list[str]
    observed_at: UtcDatetime | None
    recommended_action: str
    needs_review: bool
    needs_review_reason: NeedsReviewReason | None
