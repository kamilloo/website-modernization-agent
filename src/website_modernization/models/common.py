from datetime import UTC
from typing import Annotated, Literal

from pydantic import AfterValidator, AwareDatetime, StrictStr


def nonblank(value: str) -> str:
    if not value.strip():
        raise ValueError("Text must not be blank")
    # JSON escapes can encode lone surrogates that cannot be persisted as UTF-8.
    value.encode("utf-8")
    return value


type RequiredText = Annotated[StrictStr, AfterValidator(nonblank)]
type UtcDatetime = Annotated[AwareDatetime, AfterValidator(lambda value: value.astimezone(UTC))]
type SchemaVersion = Literal["1.0"]
