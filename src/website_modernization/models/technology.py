from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import ConfigDict, Field, model_validator

from ..network.policy import CONFIG_VERSION, POLICY_VERSION
from ._assessment import AssessmentEnvelope
from .common import UtcDatetime
from .evidence import Evidence, EvidenceType, VerificationStatus
from .http import SHA256, HTTPResult
from .signatures import (
    SIGNATURE_SHA256,
    Category,
    Confidence,
    Rule,
    RuleID,
    Version,
    confidence_for,
    load_catalogue,
)
from .tool import ToolRequest, ToolResult, ToolStatus
from .web import WebHostname, WebModel, WebOrigin

MAX_TECHNOLOGY_OUTPUT = 1024 * 1024


class HTTPArtifactSource(ToolResult[HTTPResult]):
    model_config = ConfigDict(extra="forbid")
    tool_name: Literal["T03"]
    tool_version: Literal["0.1.0"]
    schema_version: Literal["1.0"]
    evidence: list[Evidence] = Field(default_factory=list, max_length=256)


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
    observed_at: UtcDatetime
    state: Literal["analyzed", "partial", "skipped", "error"]
    reason: (
        Literal[
            "truncated",
            "empty",
            "encoding",
            "resource_limit",
            "timeout",
            "analysis_failed",
            "oversized_attribute",
            "ambiguous_boundary",
        ]
        | None
    ) = None
    decoding: Literal["utf-8", "utf-8-bom", "windows-1252", "iso-8859-1", "iso-8859-2"] | None = (
        None
    )
    truncated: bool
    resource_guard: (
        Literal[
            "event_limit",
            "inert_nesting_limit",
            "tag_or_attribute_limit",
            "match_limit",
            "raw_text_buffer",
            "unfinished_buffer",
        ]
        | None
    ) = None
    recovered_style_blocks: Annotated[int, Field(strict=True, ge=0, le=255)] = 0
    oversized_values_omitted: Annotated[int, Field(strict=True, ge=0, le=512)] = 0

    @model_validator(mode="after")
    def check_coverage(self) -> Self:
        if (
            (self.state == "analyzed") != (self.reason is None)
            or (self.state == "analyzed" and (self.truncated or self.decoding is None))
            or (self.reason == "truncated" and not self.truncated)
            or ((self.reason == "resource_limit") != (self.resource_guard is not None))
            or (self.reason == "oversized_attribute" and not self.oversized_values_omitted)
            or (self.oversized_values_omitted > 0 and self.state in {"analyzed", "skipped"})
            or (
                (self.recovered_style_blocks or self.oversized_values_omitted)
                and self.decoding is None
            )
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
    detector_version: Literal["0.1.1"] = "0.1.1"
    signature_version: Literal["1.1"]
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
        Literal[
            "incomplete_source",
            "incomplete_artifact",
            "version_conflict",
            "output_limit",
            "construction_failed",
        ],
        ...,
    ] = Field(max_length=5)

    @model_validator(mode="after")
    def check_summary(self) -> Self:
        from .web import web_hosts

        web_hosts(self.hostname, self.registrable_domain)
        groups = self.findings + self.feature_signals
        if (
            self.signature_sha256 != SIGNATURE_SHA256
            or self.analyzed_count != sum(item.decoding is not None for item in self.artifacts)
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


class TechnologyToolResult(AssessmentEnvelope[TechnologyResult]):
    output_limit = MAX_TECHNOLOGY_OUTPUT
    tool_name: Literal["T06"] = "T06"
    # T06 deliberately advances independently of the generic tool envelope.
    schema_version: Literal["1.1"] = "1.1"  # type: ignore[assignment]
    tool_version: Literal["0.1.1"] = "0.1.1"

    @model_validator(mode="after")
    def verify_evidence(self) -> Self:
        data = self.data
        if data is None:
            return self
        if self.target != data.hostname:
            raise ValueError("Technology target does not match the capture.")
        if self.status == ToolStatus.SUCCESS and (
            data.input_status != "success"
            or data.limitations
            or not any(item.state == "analyzed" for item in data.artifacts)
            or any(item.state in {"partial", "error"} for item in data.artifacts)
        ):
            raise ValueError("Technology success requires complete eligible coverage.")
        groups = data.findings + data.feature_signals
        if not groups and not self.evidence:
            return self
        index = self.evidence_index()
        artifacts = {str(item.artifact_id): item for item in data.artifacts}
        rules = {row[0]: row for row in load_catalogue().rules}
        used: set[UUID] = set()
        for finding in groups:
            inference = index.get(finding.evidence_id)
            if (
                inference is None
                or inference.source != "T06"
                or inference.subject != finding.origin
                or inference.attribute != "technology.inference"
                or inference.evidence_type != EvidenceType.INFERRED
                or inference.value != finding.technology_id
                or tuple(inference.supporting_evidence_ids) != finding.observation_ids
                or inference.details
                != {"confidence": finding.confidence, "versions": list(finding.versions)}
                or inference.verification_status
                != (
                    VerificationStatus.CONFLICTING
                    if len(finding.versions) > 1
                    else VerificationStatus.UNVERIFIED
                )
            ):
                raise ValueError("Technology inference does not match the finding.")
            group_ids = {finding.evidence_id, *finding.observation_ids}
            if group_ids & used:
                raise ValueError("Evidence belongs to multiple technology findings.")
            used.update(group_ids)
            matches: list[tuple[UUID, int, Rule]] = []
            seen: set[tuple[UUID, str, str | None]] = set()
            versions: set[str] = set()
            for identifier in finding.observation_ids:
                item = index[identifier]
                artifact_id = item.details.get("artifact_id")
                rule_id = item.details.get("signature_id")
                artifact = artifacts.get(artifact_id) if isinstance(artifact_id, str) else None
                rule = rules.get(rule_id) if isinstance(rule_id, str) else None
                ordinal = item.details.get("tag_ordinal")
                version = item.details.get("version")
                if (
                    artifact is None
                    or artifact.decoding is None
                    or rule is None
                    or not isinstance(ordinal, int)
                    or isinstance(ordinal, bool)
                    or not 1 <= ordinal <= 100_000
                    or not (version is None or isinstance(version, str))
                    or item.source != "T06"
                    or item.subject != finding.origin
                    or artifact.origin != finding.origin
                    or item.observed_at != artifact.observed_at
                    or item.attribute != "technology.marker"
                    or item.evidence_type != EvidenceType.OBSERVED
                    or item.verification_status != VerificationStatus.UNVERIFIED
                    or item.value != rule[5]
                    or rule[1:4] != (finding.technology_id, finding.name, finding.category)
                    or item.details
                    != {
                        "input_execution_id": str(data.input_execution_id),
                        "artifact_id": str(artifact.artifact_id),
                        "artifact_sha256": artifact.sha256,
                        "probe_id": str(artifact.probe_id),
                        "hop_id": str(artifact.hop_id),
                        "signature_id": rule[0],
                        "marker_kind": rule[4],
                        "signal_family": rule[7],
                        "tag_ordinal": ordinal,
                        "version": version,
                    }
                    or (version is not None and rule[4] not in {"generator", "version-attribute"})
                    or (rule[4] == "version-attribute" and version is None)
                ):
                    raise ValueError("Technology marker provenance does not match the capture.")
                marker = (artifact.artifact_id, rule[0], version)
                if marker in seen:
                    raise ValueError("Repeated technology observation.")
                seen.add(marker)
                if version is not None:
                    versions.add(version)
                matches.append((artifact.artifact_id, ordinal, rule))
            if (
                finding.signature_ids != tuple(sorted({rule[0] for _, _, rule in matches}))
                or finding.versions != tuple(sorted(versions))
                or finding.confidence != confidence_for(matches, finding.versions)
                or inference.observed_at
                != max(index[item].observed_at for item in finding.observation_ids)
            ):
                raise ValueError("Technology summary does not match the marker evidence.")
        if used != index.keys():
            raise ValueError("Unreferenced technology evidence.")
        return self
