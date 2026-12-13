from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import ConfigDict, Field, model_validator

from ..network.policy import CONFIG_VERSION, POLICY_VERSION
from .http import SHA256, HTTPResult
from .tool import ToolRequest, ToolResult
from .web import WebHostname, WebModel, WebOrigin

MAX_TECHNOLOGY_OUTPUT = 1024 * 1024
type Category = Literal[
    "cms", "builder", "ecommerce", "framework", "static_generator", "language", "cdn", "feature"
]
type Confidence = Literal["high", "medium", "low"]
type RuleID = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,63}$")]
type Version = Annotated[str, Field(pattern=r"^[0-9]{1,6}(?:\.[0-9]{1,6}){0,3}$")]


class HTTPArtifactSource(ToolResult[HTTPResult]):
    model_config = ConfigDict(extra="forbid")
    tool_name: Literal["T03"]
    tool_version: Literal["0.1.0"]
    schema_version: Literal["1.0"]


class TechnologyRequest(ToolRequest):
    target: Literal["T03 artifact"] = "T03 artifact"
    timeout: Annotated[float, Field(strict=True, gt=0, le=60)] = 15.0
    policy_version: Literal["1.0"] = POLICY_VERSION
    config_version: Literal["1.0"] = CONFIG_VERSION
    source: ToolResult[HTTPResult]


class ArtifactAssessment(WebModel):
    artifact_id: UUID
    probe_id: UUID
    hop_id: UUID
    origin: WebOrigin
    sha256: SHA256
    state: Literal["analyzed", "partial", "skipped", "error"]
    reason: (
        Literal["truncated", "empty", "encoding", "resource_limit", "timeout", "analysis_failed"]
        | None
    ) = None
    decoding: Literal["utf-8", "utf-8-bom", "windows-1252", "iso-8859-1", "iso-8859-2"] | None = (
        None
    )
    truncated: bool

    @model_validator(mode="after")
    def check_coverage(self) -> Self:
        if (
            (self.state == "analyzed") != (self.reason is None)
            or (self.state == "analyzed" and (self.truncated or self.decoding is None))
            or (self.reason == "truncated" and not self.truncated)
            or (self.state == "skipped") != (self.reason == "empty")
        ):
            raise ValueError("Artifact coverage does not reconcile.")
        return self


class TechnologyFinding(WebModel):
    technology_id: RuleID
    name: str = Field(min_length=1, max_length=64)
    category: Category
    origin: WebOrigin
    confidence: Confidence
    versions: tuple[Version, ...] = Field(default=(), max_length=16)
    version_confidence: Literal["high"] | None = None
    signature_ids: tuple[RuleID, ...] = Field(min_length=1, max_length=64)
    observation_ids: tuple[UUID, ...] = Field(min_length=1, max_length=64)
    evidence_id: UUID

    @model_validator(mode="after")
    def check_finding(self) -> Self:
        if (
            self.versions != tuple(sorted(set(self.versions)))
            or (self.version_confidence is not None) != (len(self.versions) == 1)
            or self.signature_ids != tuple(sorted(set(self.signature_ids)))
            or len(set(self.observation_ids)) != len(self.observation_ids)
            or self.evidence_id in self.observation_ids
        ):
            raise ValueError("Technology finding references do not reconcile.")
        return self


class TechnologyResult(WebModel):
    input_execution_id: UUID
    hostname: WebHostname
    registrable_domain: WebHostname
    detector_version: Literal["0.1.0"] = "0.1.0"
    signature_version: Literal["1.0"]
    signature_sha256: SHA256
    signature_provenance: Literal["original-project-rules"] = "original-project-rules"
    signature_license: Literal["MIT"] = "MIT"
    input_status: Literal["success", "partial", "failed", "timeout", "blocked", "skipped"]
    artifacts: tuple[ArtifactAssessment, ...] = Field(max_length=4)
    findings: tuple[TechnologyFinding, ...] = Field(max_length=128)
    feature_signals: tuple[TechnologyFinding, ...] = Field(max_length=128)
    analyzed_count: int = Field(ge=0, le=4)
    detection_state: Literal["detected", "unknown"]
    limitations: tuple[
        Literal["incomplete_source", "incomplete_artifact", "version_conflict", "output_limit"], ...
    ] = Field(max_length=4)

    @model_validator(mode="after")
    def check_summary(self) -> Self:
        from .web import web_hosts

        web_hosts(self.hostname, self.registrable_domain)
        groups = self.findings + self.feature_signals
        if (
            self.analyzed_count != sum(item.decoding is not None for item in self.artifacts)
            or len({item.artifact_id for item in self.artifacts}) != len(self.artifacts)
            or len({(item.technology_id, item.origin) for item in groups}) != len(groups)
            or len({item.evidence_id for item in groups}) != len(groups)
            or any(item.category == "feature" for item in self.findings)
            or any(item.category != "feature" for item in self.feature_signals)
            or any(item.origin not in {a.origin for a in self.artifacts} for item in groups)
            or self.detection_state != ("detected" if groups else "unknown")
        ):
            raise ValueError("Technology result does not reconcile.")
        return self
