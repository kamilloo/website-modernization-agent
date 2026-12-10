from enum import StrEnum
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, JsonValue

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
