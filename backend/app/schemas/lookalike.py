from typing import Literal

from pydantic import BaseModel

from app.schemas.common import UtcDatetime

LookalikeMethod = Literal[
    "adjacent_transposition", "omission", "insertion", "substitution", "hyphenation", "homoglyph"
]


class Lookalike(BaseModel):
    candidate_domain: str
    matched_domain: str
    method: LookalikeMethod
    # The four fields below stay empty in v0.1: candidates are generated offline and never resolved.
    similarity_score: float | None = None
    dns_status: Literal["unknown"] = "unknown"
    mx_present: bool | None = None
    certificate_evidence: list[str] | None = None
    status: Literal["candidate"] = "candidate"
    source: Literal["offline_generator"] = "offline_generator"
    observed_at: UtcDatetime
