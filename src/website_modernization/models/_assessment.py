"""Shared envelope checks for the two M06 tools."""

from typing import ClassVar, Self
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .evidence import Evidence, EvidenceType
from .tool import ToolResult, ToolStatus


class AssessmentEnvelope[D: BaseModel](ToolResult[D]):
    output_limit: ClassVar[int]
    model_config = ConfigDict(extra="forbid")
    evidence: list[Evidence] = Field(default_factory=list, max_length=512)

    @model_validator(mode="after")
    def check_references(self) -> Self:
        by_id = {item.evidence_id: item for item in self.evidence}
        if len(by_id) != len(self.evidence):
            raise ValueError("Duplicate evidence identity.")
        for item in self.evidence:
            support = item.supporting_evidence_ids
            if len(set(support)) != len(support) or any(
                identifier not in by_id
                or by_id[identifier].evidence_type
                not in {EvidenceType.OBSERVED, EvidenceType.REPORTED}
                for identifier in support
            ):
                raise ValueError("Invalid supporting evidence reference.")
            if (item.evidence_type == EvidenceType.INFERRED) != bool(support):
                raise ValueError("Evidence type does not match its references.")
        if self.data is None and (self.evidence or self.status == ToolStatus.SUCCESS):
            raise ValueError("Missing assessment data.")
        if self.serialized_size() > self.output_limit:
            raise ValueError("Assessment output exceeds its envelope limit.")
        return self

    def evidence_index(self) -> dict[UUID, Evidence]:
        return {item.evidence_id: item for item in self.evidence}

    def serialized_size(self) -> int:
        return len(self.model_dump_json().encode("utf-8")) + 1
