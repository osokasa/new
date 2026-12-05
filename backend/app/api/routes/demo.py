from fastapi import APIRouter, Depends, Request

from app.collectors.synthetic import dataset_paths, synthetic_roots
from app.core.auth import current_user
from app.db.models import User

router = APIRouter(tags=["demo"])


@router.get("/demo-targets")
def demo_targets(request: Request, _: User = Depends(current_user)) -> dict:
    """Fictional .test domains with bundled datasets, so the UI can offer them for the demo."""
    return {"items": list(synthetic_roots(dataset_paths(request.app.state.settings.synthetic_dataset_path)))}
