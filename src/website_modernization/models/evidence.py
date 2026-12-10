import json
from enum import StrEnum
from typing import Self
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, JsonValue, field_validator, model_validator

from .common import RequiredText, UtcDatetime


class EvidenceType(StrEnum):
    OBSERVED = "observed"
    REPORTED = "reported"
    INFERRED = "inferred"
    ASSUMED = "assumed"
    UNKNOWN = "unknown"


class VerificationStatus(StrEnum):
    UNVERIFIED = "unverified"
    VERIFIED = "verified"
    CONFLICTING = "conflicting"


class Evidence(BaseModel):
    model_config = ConfigDict(allow_inf_nan=False)

    evidence_id: UUID
    subject: RequiredText
    attribute: RequiredText
    value: JsonValue = None
    evidence_type: EvidenceType
    source: RequiredText
    observed_at: UtcDatetime
    verification_status: VerificationStatus
    supporting_evidence_ids: list[UUID] = Field(default_factory=list)
    details: dict[str, JsonValue] = Field(default_factory=dict)

    @field_validator("value", "details", mode="before")
    @classmethod
    def require_utf8_json(cls, payload: object) -> object:
        # Check before coercion so invalid strings and keys cannot be silently replaced.
        try:
            json.dumps(payload, ensure_ascii=False, allow_nan=False).encode("utf-8")
        except (TypeError, ValueError, RecursionError):
            raise ValueError("Evidence payload must be valid UTF-8 JSON") from None
        return payload

    @model_validator(mode="after")
    def require_unknown_value_to_be_null(self) -> Self:
        if self.evidence_type == EvidenceType.UNKNOWN and self.value is not None:
            raise ValueError("Unknown evidence requires a null value")
        return self
