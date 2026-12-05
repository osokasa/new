"""Job lifecycle around the pure pipeline: QUEUED -> RUNNING -> COMPLETED | PARTIAL | FAILED."""

import logging
import uuid
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.collectors.base import CollectedInput, CollectorUnavailable
from app.collectors.live import build_client, collect_live
from app.collectors.synthetic import dataset_paths, load_synthetic, synthetic_roots
from app.core.config import Settings
from app.core.errors import AppError
from app.db.models import Scan, Target, User
from app.db.repository import save_result, save_sources
from app.schemas.scan import Policy, ScanCreate, SourceStatus
from app.services.pipeline import resolve_target, run_pipeline

logger = logging.getLogger("omicron.scans")

GENERIC_FAILURE = "Scan failed; see server logs with the scan id"


def policy_from(settings: Settings) -> Policy:
    # Bundled .test datasets are always scannable: fictional data, so demos never need a real company.
    roots = [*settings.allowed_root_domains, *synthetic_roots(dataset_paths(settings.synthetic_dataset_path))]
    return Policy(allowed_root_domains=list(dict.fromkeys(roots)),
                  outbound_requests_allowed=settings.outbound_requests_allowed,
                  active_scan_enabled=settings.active_scan_enabled)


def data_mode_for(domain: str, settings: Settings) -> str:
    # .test is reserved (RFC 2606) and can never exist on the internet, so it always uses the dataset.
    return "live" if settings.data_source == "live" and not domain.endswith(".test") else "synthetic"


def _collect(scan: Scan, settings: Settings) -> CollectedInput:
    if scan.data_mode == "synthetic":
        return load_synthetic(dataset_paths(settings.synthetic_dataset_path), scan.domain, scan.brand_label)
    with build_client() as client:
        return collect_live(scan.domain, scan.brand_label, scan.created_at, policy_from(settings), client)


def _target(session: Session, owner: User, root: str) -> Target:
    target = session.scalar(select(Target).where(Target.owner_user_id == owner.id, Target.root_domain == root))
    if target is None:
        target = Target(owner_user_id=owner.id, root_domain=root, created_at=datetime.now(UTC))
        session.add(target)
        session.flush()
    return target


def create_scan(session: Session, owner: User, request: ScanCreate, settings: Settings) -> Scan:
    # Validation and scope run before anything is stored: rejected requests leave no rows.
    domain, root = resolve_target(request.domain, policy_from(settings))
    scan = Scan(
        id=f"scan-{uuid.uuid4().hex[:16]}", target_id=_target(session, owner, root).id, owner_user_id=owner.id,
        domain=domain, brand_label=request.brand_label, status="QUEUED", data_mode=data_mode_for(domain, settings),
        created_at=datetime.now(UTC),
    )
    session.add(scan)
    session.commit()
    return scan


def _fail(session: Session, scan: Scan, message: str, sources: list[SourceStatus]) -> None:
    session.rollback()
    scan.status = "FAILED"
    scan.safe_error = message
    scan.finished_at = datetime.now(UTC)
    save_sources(session, scan.id, sources)
    session.commit()


def run_scan(session_factory: sessionmaker[Session], scan_id: str, settings: Settings) -> None:
    with session_factory() as session:
        scan = session.get(Scan, scan_id)
        if scan is None or scan.status != "QUEUED":
            return
        scan.status = "RUNNING"
        scan.started_at = datetime.now(UTC)
        session.commit()
        try:
            collected = _collect(scan, settings)
            result = run_pipeline(collected.payload, as_of=collected.as_of, policy=policy_from(settings))
            save_result(session, scan.id, collected.payload, result)
            scan.as_of = result.as_of
            scan.status = result.job_status
            scan.finished_at = datetime.now(UTC)
            session.commit()
        except CollectorUnavailable as exc:
            logger.warning("scan_failed scan_id=%s reason=collector_unavailable", scan_id)
            _fail(session, scan, str(exc), [SourceStatus(source="synthetic_dataset", status="failed",
                                                         message=str(exc))])
        except Exception as exc:  # noqa: BLE001 - any failure must end as FAILED, never stuck in RUNNING
            # Only the exception type is logged: messages can carry input data.
            logger.error("scan_failed scan_id=%s type=%s", scan_id, type(exc).__name__)
            _fail(session, scan, GENERIC_FAILURE, [])


def get_owned_scan(session: Session, owner: User, scan_id: str) -> Scan:
    """Server-side ownership: someone else's scan answers exactly like a missing one (no existence leak)."""
    scan = session.get(Scan, scan_id)
    if scan is None or scan.owner_user_id != owner.id:
        raise AppError(404, "not_found", "Scan not found")
    return scan
