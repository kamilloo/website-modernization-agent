from enum import StrEnum
from typing import Annotated
from uuid import UUID

from pydantic import BaseModel, Field, StrictBool

from .common import RequiredText, SchemaVersion, UtcDatetime
from .evidence import Evidence


class ToolStatus(StrEnum):
    SUCCESS = "success"
    PARTIAL = "partial"
    FAILED = "failed"
    TIMEOUT = "timeout"
    BLOCKED = "blocked"
    SKIPPED = "skipped"


class ToolError(BaseModel):
    code: RequiredText
    message: RequiredText
    retryable: StrictBool


class ToolRequest(BaseModel):
    target: RequiredText
    timeout: Annotated[float, Field(strict=True, gt=0, allow_inf_nan=False)]
    policy_version: RequiredText
    config_version: RequiredText


class ToolResult[DataT: BaseModel](BaseModel):
    schema_version: SchemaVersion = "1.0"
    tool_name: RequiredText
    tool_version: RequiredText
    execution_id: UUID
    target: RequiredText
    status: ToolStatus
    started_at: UtcDatetime
    duration_ms: Annotated[int, Field(strict=True, ge=0)]
    data: DataT | None = None
    evidence: list[Evidence] = Field(default_factory=list)
    warnings: list[RequiredText] = Field(default_factory=list)
    errors: list[ToolError] = Field(default_factory=list)
