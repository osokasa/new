from fastapi import APIRouter, Depends

from app.api.routes.scans import ScanId
from app.schemas.asset import Asset
from app.schemas.common import ItemList
from app.services.scan_reader import ScanReader, get_reader

router = APIRouter(prefix="/scans", tags=["assets"])


@router.get("/{scan_id}/assets", response_model=ItemList[Asset])
def list_assets(scan_id: ScanId, reader: ScanReader = Depends(get_reader)) -> ItemList[Asset]:
    items = reader.assets(scan_id)
    return ItemList[Asset](items=items, count=len(items), data_mode=reader.data_mode(scan_id))
