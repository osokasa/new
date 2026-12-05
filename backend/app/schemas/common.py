from datetime import UTC, datetime
from typing import Annotated, Generic, Literal, TypeVar

from pydantic import AfterValidator, AwareDatetime, BaseModel, ConfigDict

T = TypeVar("T")

DataMode = Literal["synthetic"]
Confidence = Literal["low", "medium", "high"]
Severity = Literal["low", "medium", "high"]


def _to_utc(value: datetime) -> datetime:
    return value.astimezone(UTC)


# Naive datetimes are rejected: an observation without a timezone cannot be aged correctly.
UtcDatetime = Annotated[AwareDatetime, AfterValidator(_to_utc)]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ItemList(BaseModel, Generic[T]):
    items: list[T]
    count: int
    data_mode: DataMode = "synthetic"
