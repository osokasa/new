from dataclasses import dataclass
from datetime import datetime

from app.schemas.scan import ScanInput


class CollectorUnavailable(Exception):
    """Raised when a collector cannot produce any input at all; the message is safe to store."""


@dataclass(frozen=True)
class CollectedInput:
    payload: ScanInput
    # Snapshot time of the data. Synthetic datasets carry their own; live collectors will use request time.
    as_of: datetime
