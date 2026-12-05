"""Reads the local synthetic dataset. No network; a broken section marks only that source as failed."""

import json
from pathlib import Path

from pydantic import TypeAdapter, ValidationError

from app.collectors.base import CollectedInput, CollectorUnavailable
from app.schemas.common import UtcDatetime
from app.schemas.scan import (
    CertificateObservation,
    InventoryRecord,
    ScanInput,
    SourceStatus,
)
from app.schemas.service import ServiceObservation

# dataset section -> (record type, source name reported when the section is unusable)
_SECTIONS = {
    "inventory": (InventoryRecord, "synthetic_inventory"),
    "certificate_observations": (CertificateObservation, "synthetic_ct"),
    "service_observations": (ServiceObservation, "synthetic_service_export"),
}
_AS_OF = TypeAdapter(UtcDatetime)


def load_synthetic(path: Path, domain: str, brand_label: str | None) -> CollectedInput:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        as_of = _AS_OF.validate_python(raw["as_of"])
        sections = raw["input"]
    except (OSError, ValueError, KeyError, TypeError, ValidationError) as exc:
        raise CollectorUnavailable("Synthetic dataset is unavailable") from exc

    records: dict[str, list] = {}
    statuses: list[SourceStatus] = []
    for name, (model, source) in _SECTIONS.items():
        try:
            records[name] = TypeAdapter(list[model]).validate_python(sections.get(name, []))
        except ValidationError:
            records[name] = []
            statuses.append(SourceStatus(source=source, status="failed",
                                         message="Synthetic section could not be parsed"))
    payload = ScanInput(root_domain=domain, brand_label=brand_label, source_statuses=statuses, **records)
    return CollectedInput(payload=payload, as_of=as_of)
