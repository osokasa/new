from typing import Literal

from pydantic import BaseModel, Field

from app.schemas.common import Confidence, StrictModel, UtcDatetime

ContextBasis = Literal["evidence", "port_signal", "standard_port", "unknown"]


class ServiceObservation(StrictModel):
    """Same shape as input record and API item; context values stay free text so
    unknown contexts are kept and flagged instead of rejected."""

    evidence_id: str = Field(min_length=1, max_length=128)
    hostname: str = Field(min_length=1, max_length=300)
    port: int = Field(ge=1, le=65535)
    protocol: Literal["tcp", "udp"]
    service_name: str | None = Field(default=None, max_length=64)
    service_context: str | None = Field(default=None, max_length=64)
    exposure_context: str | None = Field(default=None, max_length=64)
    source: str = Field(min_length=1, max_length=64)
    observed_at: UtcDatetime | None = None
    confidence: Confidence | None = None
    # v0.2 hooks, filled by live collectors only.
    ip: str | None = Field(default=None, max_length=45)
    known_vulns: list[str] = Field(default=[], max_length=200)
    context_basis: ContextBasis | None = None
    freshness_basis: Literal["source_refresh_cycle"] | None = None


class DroppedService(BaseModel):
    evidence_id: str
    hostname: str
    reason: Literal["invalid_hostname", "host_not_an_in_scope_asset", "duplicate_superseded",
                    "shared_infrastructure"]
