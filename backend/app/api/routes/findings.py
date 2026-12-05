from fastapi import APIRouter, Depends

from app.api.routes.scans import ScanId
from app.schemas.common import ItemList, Severity
from app.schemas.finding import Finding
from app.services.scan_reader import ScanReader, get_reader

router = APIRouter(prefix="/scans", tags=["findings"])


@router.get("/{scan_id}/findings", response_model=ItemList[Finding])
def list_findings(scan_id: ScanId, severity: Severity | None = None,
                  reader: ScanReader = Depends(get_reader)) -> ItemList[Finding]:
    items = reader.findings(scan_id, severity)
    return ItemList[Finding](items=items, count=len(items), data_mode=reader.data_mode(scan_id))
