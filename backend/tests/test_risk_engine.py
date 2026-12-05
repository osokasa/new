from datetime import UTC, datetime, timedelta

import pytest

from app.schemas.service import ServiceObservation
from app.services.risk_engine import (
    assess,
    confidence_score,
    recency_value,
    risk_score,
    severity,
)

AS_OF = datetime(2026, 12, 5, 8, tzinfo=UTC)


@pytest.mark.parametrize("age, expected", [
    (timedelta(0), 80),
    (timedelta(hours=24), 80),
    (timedelta(hours=24, seconds=1), 60),
    (timedelta(days=7), 60),
    (timedelta(days=7, seconds=1), 40),
    (timedelta(days=30), 40),
    (timedelta(days=30, seconds=1), 20),
])
def test_recency_boundaries(age, expected):
    assert recency_value(AS_OF, AS_OF - age) == expected


def test_recency_missing_and_future():
    assert recency_value(AS_OF, None) is None
    assert recency_value(AS_OF, AS_OF + timedelta(seconds=1)) is None


def test_acceptance_scores():
    assert risk_score(80, 70, 80) == 77 and severity(77) == "high"
    assert risk_score(20, 30, 80) == 35 and severity(35) == "low"


def test_half_rounds_up_not_to_even():
    # 0.5*1 + 0.3*0 + 0.2*0 = 0.5 -> 1 ; 0.5*5 = 2.5 -> 3 (round() would give 0 and 2)
    assert risk_score(1, 0, 0) == 1
    assert risk_score(5, 0, 0) == 3
    assert risk_score(3, 0, 0) == 2


@pytest.mark.parametrize("score, level", [(0, "low"), (39, "low"), (40, "medium"), (69, "medium"),
                                          (70, "high"), (100, "high")])
def test_severity_bands(score, level):
    assert severity(score) == level


def test_confidence_mapping():
    assert [confidence_score(c) for c in ("low", "medium", "high", None)] == [30, 60, 90, None]


def _service(**overrides):
    data = {"evidence_id": "svc-x", "hostname": "ops.omicron.test", "port": 8443, "protocol": "tcp",
            "service_context": "management_interface", "exposure_context": "external_observation",
            "source": "svc", "observed_at": AS_OF - timedelta(hours=1), "confidence": "medium"}
    return ServiceObservation(**(data | overrides))


@pytest.mark.parametrize("overrides, reason", [
    ({"service_context": "database"}, "unknown_service_context"),
    ({"service_context": None}, "unknown_service_context"),
    ({"exposure_context": "internal_scan"}, "unsupported_exposure_context"),
    ({"observed_at": None}, "missing_observed_at"),
    ({"observed_at": AS_OF + timedelta(days=1)}, "future_observed_at"),
])
def test_unscorable_observations_need_review(overrides, reason):
    result = assess(_service(**overrides), AS_OF)
    assert result.risk_score is None and result.severity is None and result.risk_factors is None
    assert result.needs_review_reason == reason


def test_port_8443_alone_is_not_a_management_interface():
    result = assess(_service(service_context=None, port=8443), AS_OF)
    assert result.text.category == "unclassified_service_observation"
    assert result.risk_score is None
