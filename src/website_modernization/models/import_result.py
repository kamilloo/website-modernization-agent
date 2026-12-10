from enum import StrEnum
from typing import Annotated, Self
from uuid import UUID

from pydantic import BaseModel, Field, model_validator

from .common import RequiredText, SchemaVersion, UtcDatetime
from .website import WebsiteGroup


class ImportFormat(StrEnum):
    JSON = "json"
    CSV = "csv"


class ImportStatus(StrEnum):
    SUCCESS = "success"
    PARTIAL = "partial"


class RejectionCode(StrEnum):
    INVALID_GROUP = "invalid_group"
    CONFLICTING_GROUP = "conflicting_group"
    INVALID_RECORD = "invalid_record"


class RejectedRecord(BaseModel):
    source_location: RequiredText
    code: RejectionCode
    message: RequiredText


type Count = Annotated[int, Field(strict=True, ge=0)]


class ImportCounts(BaseModel):
    group_count: Count
    input_records: Count
    accepted_records: Count
    rejected_records: Count
    distinct_raw_targets: Count
    duplicate_occurrences: Count

    @classmethod
    def from_records(cls, groups: list[WebsiteGroup], rejected_count: int) -> Self:
        targets = [seed.original_url for group in groups for seed in group.websites]
        distinct = len(set(targets))
        return cls(
            group_count=len(groups),
            input_records=len(targets) + rejected_count,
            accepted_records=len(targets),
            rejected_records=rejected_count,
            distinct_raw_targets=distinct,
            duplicate_occurrences=len(targets) - distinct,
        )


class ImportResult(BaseModel):
    schema_version: SchemaVersion = "1.0"
    run_id: UUID
    source_id: RequiredText
    format: ImportFormat
    started_at: UtcDatetime
    status: ImportStatus
    groups: list[WebsiteGroup]
    rejected_records: list[RejectedRecord]
    warnings: list[RequiredText]
    counts: ImportCounts

    @model_validator(mode="after")
    def reconcile(self) -> Self:
        if self.counts != ImportCounts.from_records(self.groups, len(self.rejected_records)):
            raise ValueError("Import counts do not match the records")
        expected = ImportStatus.PARTIAL if self.rejected_records else ImportStatus.SUCCESS
        if self.status != expected:
            raise ValueError("Import status does not match the rejections")
        return self
