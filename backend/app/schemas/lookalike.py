from typing import Literal

from pydantic import BaseModel, Field

from app.schemas.common import StrictModel, UtcDatetime

LookalikeMethod = Literal[
    "adjacent_transposition", "omission", "insertion", "substitution", "hyphenation", "homoglyph", "observed"
]
DnsStatus = Literal["unknown", "resolves", "no_record"]


class LookalikeObservation(StrictModel):
    """A lookalike reported by a data source (brand monitor feed). We never resolve or visit it ourselves."""

    candidate_domain: str = Field(min_length=1, max_length=300)
    dns_status: DnsStatus = "unknown"
    certificate_evidence: list[str] | None = None
    source: str = Field(min_length=1, max_length=64)
    observed_at: UtcDatetime | None = None


class Lookalike(BaseModel):
    candidate_domain: str
    matched_domain: str
    method: LookalikeMethod
    # Generated candidates keep these empty (never resolved); observed ones carry what the source reported.
    similarity_score: float | None = None
    dns_status: DnsStatus = "unknown"
    mx_present: bool | None = None
    certificate_evidence: list[str] | None = None
    status: Literal["candidate"] = "candidate"
    source: str = "offline_generator"
    observed_at: UtcDatetime
