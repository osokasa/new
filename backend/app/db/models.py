from datetime import UTC, datetime

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    TypeDecorator,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class UtcDateTime(TypeDecorator):
    """SQLite drops timezones; store naive UTC and hand back aware UTC datetimes."""

    impl = DateTime
    cache_ok = True

    def process_bind_param(self, value, dialect):
        return value.astimezone(UTC).replace(tzinfo=None) if value is not None else None

    def process_result_value(self, value, dialect):
        return value.replace(tzinfo=UTC) if value is not None else None


class Base(DeclarativeBase):
    pass


def _scan_fk() -> Mapped[str]:
    return mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(UtcDateTime)


class Target(Base):
    __tablename__ = "targets"
    __table_args__ = (UniqueConstraint("owner_user_id", "root_domain"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    owner_user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    root_domain: Mapped[str] = mapped_column(String(253))
    created_at: Mapped[datetime] = mapped_column(UtcDateTime)


class Scan(Base):
    __tablename__ = "scans"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id"), index=True)
    owner_user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    domain: Mapped[str] = mapped_column(String(253))
    brand_label: Mapped[str | None] = mapped_column(String(63))
    status: Mapped[str] = mapped_column(String(16))
    data_mode: Mapped[str] = mapped_column(String(16))
    as_of: Mapped[datetime | None] = mapped_column(UtcDateTime)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime)
    started_at: Mapped[datetime | None] = mapped_column(UtcDateTime)
    finished_at: Mapped[datetime | None] = mapped_column(UtcDateTime)
    safe_error: Mapped[str | None] = mapped_column(String(200))


class ScanSource(Base):
    __tablename__ = "scan_sources"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[str] = _scan_fk()
    source: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(32))
    safe_message: Mapped[str | None] = mapped_column(String(200))


class Evidence(Base):
    __tablename__ = "evidence"
    __table_args__ = (UniqueConstraint("scan_id", "evidence_id"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[str] = _scan_fk()
    evidence_id: Mapped[str] = mapped_column(String(128))
    source: Mapped[str] = mapped_column(String(64))
    kind: Mapped[str] = mapped_column(String(16))
    observed_at: Mapped[datetime | None] = mapped_column(UtcDateTime)


class AssetRow(Base):
    __tablename__ = "assets"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[str] = _scan_fk()
    hostname: Mapped[str] = mapped_column(String(253))
    asset_type: Mapped[str] = mapped_column(String(16))
    ownership_status: Mapped[str] = mapped_column(String(16))
    ownership_evidence: Mapped[list] = mapped_column(JSON)
    sources: Mapped[list] = mapped_column(JSON)
    evidence: Mapped[list] = mapped_column(JSON)
    first_seen: Mapped[datetime | None] = mapped_column(UtcDateTime)
    last_seen: Mapped[datetime | None] = mapped_column(UtcDateTime)


class ServiceRow(Base):
    __tablename__ = "services"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[str] = _scan_fk()
    evidence_id: Mapped[str] = mapped_column(String(128))
    hostname: Mapped[str] = mapped_column(String(253))
    port: Mapped[int] = mapped_column(Integer)
    protocol: Mapped[str] = mapped_column(String(8))
    service_name: Mapped[str | None] = mapped_column(String(64))
    service_context: Mapped[str | None] = mapped_column(String(64))
    exposure_context: Mapped[str | None] = mapped_column(String(64))
    source: Mapped[str] = mapped_column(String(64))
    observed_at: Mapped[datetime | None] = mapped_column(UtcDateTime)
    confidence: Mapped[str | None] = mapped_column(String(8))
    ip: Mapped[str | None] = mapped_column(String(45))
    known_vulns: Mapped[list] = mapped_column(JSON, default=list)
    context_basis: Mapped[str | None] = mapped_column(String(16))
    freshness_basis: Mapped[str | None] = mapped_column(String(32))


class LookalikeRow(Base):
    __tablename__ = "lookalikes"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[str] = _scan_fk()
    candidate_domain: Mapped[str] = mapped_column(String(253))
    matched_domain: Mapped[str] = mapped_column(String(253))
    method: Mapped[str] = mapped_column(String(32))
    similarity_score: Mapped[float | None] = mapped_column(Float)
    dns_status: Mapped[str] = mapped_column(String(16))
    mx_present: Mapped[bool | None] = mapped_column(Boolean)
    certificate_evidence: Mapped[list | None] = mapped_column(JSON)
    status: Mapped[str] = mapped_column(String(16))
    source: Mapped[str] = mapped_column(String(32))
    observed_at: Mapped[datetime] = mapped_column(UtcDateTime)


class FindingRow(Base):
    __tablename__ = "findings"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[str] = _scan_fk()
    rank: Mapped[int] = mapped_column(Integer)
    finding_id: Mapped[str] = mapped_column(String(140))
    hostname: Mapped[str] = mapped_column(String(253))
    port: Mapped[int] = mapped_column(Integer)
    title: Mapped[str] = mapped_column(String(200))
    category: Mapped[str] = mapped_column(String(64))
    severity: Mapped[str | None] = mapped_column(String(8), index=True)
    risk_score: Mapped[int | None] = mapped_column(Integer)
    impact: Mapped[int | None] = mapped_column(Integer)
    exposure: Mapped[int | None] = mapped_column(Integer)
    recency: Mapped[int | None] = mapped_column(Integer)
    confidence_score: Mapped[int | None] = mapped_column(Integer)
    observed_at: Mapped[datetime | None] = mapped_column(UtcDateTime)
    recommended_action: Mapped[str] = mapped_column(Text)
    needs_review: Mapped[bool] = mapped_column(Boolean)
    needs_review_reason: Mapped[str | None] = mapped_column(String(40))


class FindingEvidence(Base):
    __tablename__ = "finding_evidence"
    finding_pk: Mapped[int] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), primary_key=True)
    position: Mapped[int] = mapped_column(Integer, primary_key=True)
    evidence_id: Mapped[str] = mapped_column(String(128))


class Exclusion(Base):
    """Hosts and service observations the pipeline refused, kept so nothing disappears silently."""

    __tablename__ = "exclusions"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[str] = _scan_fk()
    kind: Mapped[str] = mapped_column(String(16))  # "host" | "service"
    subject: Mapped[str] = mapped_column(String(300))
    reason: Mapped[str] = mapped_column(String(40))
    evidence: Mapped[list] = mapped_column(JSON)


def utcnow() -> datetime:
    return datetime.now(UTC)
