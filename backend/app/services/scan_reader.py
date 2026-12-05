"""One read interface for routes, two backends: stored scans (default) and a static mock (DATA_SOURCE=mock).
Both return the same schemas, so the UI cannot tell the shapes apart."""

import json
from pathlib import Path
from typing import Protocol

from fastapi import Depends, Request
from sqlalchemy.orm import Session

from app.core.auth import current_user
from app.core.errors import AppError
from app.db import repository
from app.db.models import User
from app.db.session import get_session
from app.schemas.asset import Asset
from app.schemas.finding import Finding
from app.schemas.lookalike import Lookalike
from app.schemas.scan import ScanStatusResponse
from app.schemas.service import ServiceObservation
from app.services.scan_orchestrator import get_owned_scan

MOCK_PATH = Path(__file__).resolve().parents[1] / "mock" / "mock_scan.json"
MOCK_SCAN_ID = "scan-mock-0001"


class ScanReader(Protocol):
    def data_mode(self, scan_id: str) -> str: ...
    def status(self, scan_id: str) -> ScanStatusResponse: ...
    def assets(self, scan_id: str) -> list[Asset]: ...
    def services(self, scan_id: str) -> list[ServiceObservation]: ...
    def lookalikes(self, scan_id: str) -> list[Lookalike]: ...
    def findings(self, scan_id: str, severity: str | None) -> list[Finding]: ...


class StoredScanReader:
    def __init__(self, session: Session, user: User):
        self.session = session
        self.user = user

    def _owned(self, scan_id: str) -> str:
        return get_owned_scan(self.session, self.user, scan_id).id

    def data_mode(self, scan_id):
        return get_owned_scan(self.session, self.user, scan_id).data_mode

    def status(self, scan_id):
        return repository.scan_status(self.session, get_owned_scan(self.session, self.user, scan_id))

    def assets(self, scan_id):
        return repository.list_assets(self.session, self._owned(scan_id))

    def services(self, scan_id):
        return repository.list_services(self.session, self._owned(scan_id))

    def lookalikes(self, scan_id):
        return repository.list_lookalikes(self.session, self._owned(scan_id))

    def findings(self, scan_id, severity):
        return repository.list_findings(self.session, self._owned(scan_id), severity)


class MockScanReader:
    def __init__(self, path: Path = MOCK_PATH):
        self.data = json.loads(path.read_text(encoding="utf-8"))

    def _check(self, scan_id: str) -> None:
        if scan_id != MOCK_SCAN_ID:
            raise AppError(404, "not_found", "Scan not found")

    def data_mode(self, scan_id):
        self._check(scan_id)
        return "synthetic"

    def status(self, scan_id):
        self._check(scan_id)
        return ScanStatusResponse(**self.data["scan"])

    def assets(self, scan_id):
        self._check(scan_id)
        return [Asset(**a) for a in self.data["assets"]]

    def services(self, scan_id):
        self._check(scan_id)
        return [ServiceObservation(**s) for s in self.data["services"]]

    def lookalikes(self, scan_id):
        self._check(scan_id)
        return [Lookalike(**lk) for lk in self.data["lookalikes"]]

    def findings(self, scan_id, severity):
        self._check(scan_id)
        items = [Finding(**f) for f in self.data["findings"]]
        return [f for f in items if severity is None or f.severity == severity]


def get_reader(request: Request, user: User = Depends(current_user),
               session: Session = Depends(get_session)) -> ScanReader:
    # Authentication runs in both modes: the mock never bypasses it.
    if request.app.state.settings.data_source == "mock":
        return MockScanReader()
    return StoredScanReader(session, user)
