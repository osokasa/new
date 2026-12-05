"""Regenerates app/mock/mock_scan.json from the golden fixture so mock mode never drifts from real shapes.

Run from backend/:  python -m scripts.export_mock
"""

import json

from app.collectors.synthetic import load_synthetic
from app.core.config import DEFAULT_DATASET
from app.schemas.scan import Policy, ScanStatusResponse, ScanSummary
from app.services.pipeline import run_pipeline
from app.services.scan_reader import MOCK_PATH, MOCK_SCAN_ID


def build_mock() -> dict:
    raw = json.loads(DEFAULT_DATASET.read_text(encoding="utf-8"))
    collected = load_synthetic((DEFAULT_DATASET,), raw["root_domain"], None)
    result = run_pipeline(collected.payload, as_of=collected.as_of, policy=Policy(**raw["policy"]))
    severities = [f.severity for f in result.findings]
    scan = ScanStatusResponse(
        scan_id=MOCK_SCAN_ID, target=result.root_domain, status=result.job_status, data_mode="synthetic",
        as_of=result.as_of,
        created_at=result.as_of, started_at=result.as_of, finished_at=result.as_of, error=None,
        sources=result.sources,
        summary=ScanSummary(assets=len(result.assets), services=len(result.services),
                            lookalikes=len(result.lookalikes), findings=len(result.findings),
                            high=severities.count("high"), medium=severities.count("medium"),
                            low=severities.count("low"), needs_review=sum(f.needs_review for f in result.findings)),
        excluded_hosts=result.excluded_hosts, dropped_services=result.dropped_services,
    )
    data = result.model_dump(mode="json")
    lists = {k: data[k] for k in ("assets", "services", "lookalikes", "findings")}
    return {"scan": scan.model_dump(mode="json"), **lists}


if __name__ == "__main__":
    MOCK_PATH.write_text(json.dumps(build_mock(), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {MOCK_PATH}")
