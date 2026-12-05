from typing import Annotated

from fastapi import APIRouter, BackgroundTasks, Depends, Path, Request
from sqlalchemy.orm import Session

from app.core.auth import current_user
from app.db.models import User
from app.db.session import get_session
from app.schemas.scan import ScanAccepted, ScanCreate, ScanStatusResponse
from app.services.pipeline import resolve_target
from app.services.scan_orchestrator import create_scan, policy_from, run_scan
from app.services.scan_reader import MOCK_SCAN_ID, ScanReader, get_reader

router = APIRouter(prefix="/scans", tags=["scans"])

ScanId = Annotated[str, Path(min_length=1, max_length=40, pattern=r"^scan-[a-z0-9-]+$")]


@router.post("", status_code=202, response_model=ScanAccepted)
def start_scan(body: ScanCreate, request: Request, background: BackgroundTasks,
               user: User = Depends(current_user), session: Session = Depends(get_session)) -> ScanAccepted:
    settings = request.app.state.settings
    if settings.data_source == "mock":
        resolve_target(body.domain, policy_from(settings))  # same 400/403 behaviour as real mode
        return ScanAccepted(scan_id=MOCK_SCAN_ID, status="QUEUED", data_mode="synthetic")
    scan = create_scan(session, user, body, settings)
    if settings.scan_execution == "inline":
        # Serverless: finish before responding; the response still reports the QUEUED acceptance.
        run_scan(request.app.state.session_factory, scan.id, settings)
    else:
        background.add_task(run_scan, request.app.state.session_factory, scan.id, settings)
    return ScanAccepted(scan_id=scan.id, status="QUEUED", data_mode=scan.data_mode)


@router.get("/{scan_id}", response_model=ScanStatusResponse)
def get_scan(scan_id: ScanId, reader: ScanReader = Depends(get_reader)) -> ScanStatusResponse:
    return reader.status(scan_id)
