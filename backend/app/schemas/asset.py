from typing import Literal

from pydantic import BaseModel

from app.schemas.common import UtcDatetime

OwnershipStatus = Literal["confirmed", "likely", "unverified"]


class Asset(BaseModel):
    hostname: str
    asset_type: Literal["subdomain", "root_domain"]
    ownership_status: OwnershipStatus
    ownership_evidence: list[str]
    sources: list[str]
    evidence: list[str]
    first_seen: UtcDatetime | None
    last_seen: UtcDatetime | None


class ExcludedHost(BaseModel):
    hostname: str
    reason: Literal["out_of_scope", "invalid_hostname"]
    evidence: list[str]
