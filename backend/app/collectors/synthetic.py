"""Local synthetic datasets for reserved .test domains. No network; a broken section marks only that source failed.

Two file formats are accepted: the native golden format (`root_domain` + `input`) and the team's run-based
format (`brand` + `runs`). The dataset is chosen by the scanned domain's root."""

import json
from functools import lru_cache
from pathlib import Path

from pydantic import TypeAdapter, ValidationError

from app.collectors.base import CollectedInput, CollectorUnavailable
from app.collectors.synthetic_runs import parse_runs
from app.core.domain import is_in_scope, normalize_hostname
from app.schemas.common import UtcDatetime
from app.schemas.lookalike import LookalikeObservation
from app.schemas.scan import CertificateObservation, DnsObservation, InventoryRecord, ScanInput, SourceStatus
from app.schemas.service import ServiceObservation

DATASETS_DIR = Path(__file__).resolve().parents[1] / "datasets"

# dataset section -> (record type, source name reported when the section is unusable)
_SECTIONS = {
    "inventory": (InventoryRecord, "synthetic_inventory"),
    "certificate_observations": (CertificateObservation, "synthetic_ct"),
    "dns_observations": (DnsObservation, "synthetic_dns"),
    "service_observations": (ServiceObservation, "synthetic_service_export"),
    "lookalike_observations": (LookalikeObservation, "synthetic_brand_monitor"),
}
_AS_OF = TypeAdapter(UtcDatetime)
UNAVAILABLE = "Synthetic dataset is unavailable"


def dataset_paths(primary: Path) -> tuple[Path, ...]:
    return (primary, *sorted(DATASETS_DIR.glob("*.json")))


def _read(path: Path) -> dict | None:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return raw if isinstance(raw, dict) else None


def _root(raw: dict) -> str | None:
    root = raw.get("root_domain") or (raw.get("brand") or {}).get("domain")
    return normalize_hostname(root) if isinstance(root, str) else None


@lru_cache
def synthetic_roots(paths: tuple[Path, ...]) -> tuple[str, ...]:
    """Roots of readable datasets. Only reserved .test names, so a dataset can never widen real-world scope."""
    roots = (_root(raw) for raw in map(_read, paths) if raw)
    return tuple(r for r in roots if r and r.endswith(".test"))


def _parse_native(raw: dict, domain: str, brand_label: str | None) -> CollectedInput:
    try:
        as_of = _AS_OF.validate_python(raw["as_of"])
        sections = raw["input"]
    except (KeyError, TypeError, ValidationError) as exc:
        raise CollectorUnavailable(UNAVAILABLE) from exc
    records: dict[str, list] = {}
    statuses: list[SourceStatus] = []
    for name, (model, source) in _SECTIONS.items():
        try:
            records[name] = TypeAdapter(list[model]).validate_python(sections.get(name, []))
        except ValidationError:
            records[name] = []
            statuses.append(SourceStatus(source=source, status="failed",
                                         message="Synthetic section could not be parsed"))
    payload = ScanInput(root_domain=domain, brand_label=brand_label, source_statuses=statuses,
                        approved_aliases=raw.get("approved_aliases", []), **records)
    return CollectedInput(payload=payload, as_of=as_of)


def load_synthetic(paths: tuple[Path, ...], domain: str, brand_label: str | None) -> CollectedInput:
    for path in paths:
        raw = _read(path)
        root = _root(raw) if raw else None
        if not root or not is_in_scope(domain, root):
            continue
        if "runs" not in raw:
            return _parse_native(raw, domain, brand_label)
        try:
            payload, as_of = parse_runs(raw, domain, brand_label)
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            raise CollectorUnavailable(UNAVAILABLE) from exc
        return CollectedInput(payload=payload, as_of=as_of)
    raise CollectorUnavailable(UNAVAILABLE)
