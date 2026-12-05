from fastapi import APIRouter, Depends

from app.api.routes.scans import ScanId
from app.schemas.common import ItemList
from app.schemas.lookalike import Lookalike
from app.services.scan_reader import ScanReader, get_reader

router = APIRouter(prefix="/scans", tags=["lookalikes"])


@router.get("/{scan_id}/lookalikes", response_model=ItemList[Lookalike])
def list_lookalikes(scan_id: ScanId, reader: ScanReader = Depends(get_reader)) -> ItemList[Lookalike]:
    items = reader.lookalikes(scan_id)
    return ItemList[Lookalike](items=items, count=len(items), data_mode=reader.data_mode(scan_id))
