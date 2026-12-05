from typing import Literal

from pydantic import BaseModel, Field

from app.schemas.asset import Asset, ExcludedHost
from app.schemas.common import DataMode, StrictModel, UtcDatetime
from app.schemas.finding import Finding
from app.schemas.lookalike import Lookalike, LookalikeObservation
from app.schemas.service import DroppedService, ServiceObservation

JobStatus = Literal["QUEUED", "RUNNING", "COMPLETED", "PARTIAL", "FAILED"]
SourceState = Literal["success", "failed", "not_configured", "disabled_by_policy"]


class Policy(BaseModel):
    allowed_root_domains: list[str]
    outbound_requests_allowed: bool = False
    active_scan_enabled: bool = False


class InventoryRecord(StrictModel):
    evidence_id: str = Field(min_length=1, max_length=128)
    hostname: str = Field(min_length=1, max_length=300)
    source: str = Field(min_length=1, max_length=64)
    observed_at: UtcDatetime | None = None


class CertificateObservation(StrictModel):
    evidence_id: str = Field(min_length=1, max_length=128)
    san_dns: list[str] = Field(max_length=1000)
    source: str = Field(min_length=1, max_length=64)
    observed_at: UtcDatetime | None = None


class DnsObservation(StrictModel):
    evidence_id: str = Field(min_length=1, max_length=128)
    hostname: str = Field(min_length=1, max_length=300)
    addresses: list[str] = Field(default=[], max_length=50)
    source: str = Field(min_length=1, max_length=64)
    observed_at: UtcDatetime | None = None


class SourceStatus(BaseModel):
    source: str
    status: SourceState
    message: str | None = None


class ScanInput(BaseModel):
    root_domain: str
    brand_label: str | None = None
    # Other registrable domains the organization owns (e.g. a second brand domain): in scope, never lookalikes.
    approved_aliases: list[str] = []
    inventory: list[InventoryRecord] = []
    certificate_observations: list[CertificateObservation] = []
    dns_observations: list[DnsObservation] = []
    service_observations: list[ServiceObservation] = []
    lookalike_observations: list[LookalikeObservation] = []
    # Statuses a collector already decided (e.g. a failed section); others are derived from records.
    source_statuses: list[SourceStatus] = []
    # Observations a collector refused before the pipeline (e.g. CDN addresses), kept for transparency.
    dropped_services: list[DroppedService] = []


class ScanResult(BaseModel):
    job_status: Literal["COMPLETED", "PARTIAL"]
    root_domain: str
    as_of: UtcDatetime
    sources: list[SourceStatus]
    assets: list[Asset]
    excluded_hosts: list[ExcludedHost]
    services: list[ServiceObservation]
    dropped_services: list[DroppedService]
    lookalikes: list[Lookalike]
    findings: list[Finding]


class ScanCreate(StrictModel):
    domain: str = Field(min_length=1, max_length=300)
    brand_label: str | None = Field(default=None, pattern=r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    mode: Literal["passive"] = "passive"


class ScanAccepted(BaseModel):
    scan_id: str
    status: JobStatus
    data_mode: DataMode


class ScanSummary(BaseModel):
    assets: int = 0
    services: int = 0
    lookalikes: int = 0
    findings: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    needs_review: int = 0


class ScanStatusResponse(BaseModel):
    scan_id: str
    target: str
    status: JobStatus
    data_mode: DataMode
    as_of: UtcDatetime | None
    created_at: UtcDatetime
    started_at: UtcDatetime | None
    finished_at: UtcDatetime | None
    error: str | None
    sources: list[SourceStatus]
    summary: ScanSummary
    excluded_hosts: list[ExcludedHost]
    dropped_services: list[DroppedService]
