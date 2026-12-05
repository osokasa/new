from fastapi import APIRouter, Depends

from app.api.routes.scans import ScanId
from app.schemas.common import ItemList
from app.schemas.service import ServiceObservation
from app.services.scan_reader import ScanReader, get_reader

router = APIRouter(prefix="/scans", tags=["services"])


@router.get("/{scan_id}/services", response_model=ItemList[ServiceObservation])
def list_services(scan_id: ScanId, reader: ScanReader = Depends(get_reader)) -> ItemList[ServiceObservation]:
    items = reader.services(scan_id)
    return ItemList[ServiceObservation](items=items, count=len(items), data_mode=reader.data_mode(scan_id))
