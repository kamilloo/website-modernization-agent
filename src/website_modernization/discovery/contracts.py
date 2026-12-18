"""Private, versioned UC-001 report contracts."""

from collections import Counter
from hashlib import sha256
from json import dumps
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ..models.common import UtcDatetime
from ..models.http import MAX_HTTP_OUTPUT
from ..models.registration import MAX_REGISTRATION_OUTPUT
from ..models.technology import MAX_TECHNOLOGY_OUTPUT
from ..models.tls import MAX_TLS_OUTPUT
from ..models.tool import ToolStatus
from ..models.web import WebHostname, WebOrigin
from ..network.policy import MAX_OUTPUT, ResolverConfig, require_resolver

type ToolID = Literal["T01", "T02", "T03", "T04", "T05", "T06"]
TOOLS: tuple[ToolID, ...] = ("T01", "T02", "T03", "T04", "T05", "T06")
TOOL_VERSIONS: dict[ToolID, Literal["0.1.0", "0.1.1"]] = {
    tool: "0.1.1" if tool in {"T01", "T06"} else "0.1.0" for tool in TOOLS
}
TIMEOUTS = dict(zip(TOOLS, (10.0, 60.0, 60.0, 30.0, 30.0, 15.0), strict=True))
MIB = 1024 * 1024
RUN_CAP = 256 * MIB
BATCH_CAP = 8 * MIB
REPORT_CAP = MIB // 2
TOOL_CAPS = dict(
    zip(
        TOOLS,
        (
            65536,
            MAX_OUTPUT,
            MAX_HTTP_OUTPUT,
            MAX_TLS_OUTPUT,
            MAX_REGISTRATION_OUTPUT,
            MAX_TECHNOLOGY_OUTPUT,
        ),
        strict=True,
    )
)
GROUP_CAP = OCCURRENCE_CAP = 1000
HOST_CAP = 100

type Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
type Count = Annotated[int, Field(ge=0)]
type Outcome = Literal[
    "CANDIDATE", "REQUIRES_REVIEW", "NOT_QUALIFIED", "INSUFFICIENT_DATA", "INVALID_TARGET"
]
OUTCOMES: tuple[Outcome, ...] = (
    "CANDIDATE",
    "REQUIRES_REVIEW",
    "NOT_QUALIFIED",
    "INSUFFICIENT_DATA",
    "INVALID_TARGET",
)
type Disposition = Literal[
    "audited_new",
    "reused_audit",
    "invalid_target",
    "identity_unresolved",
    "scope_excluded",
    "not_attempted_budget",
    "not_attempted_limit",
]
type RuleID = Literal["R01", "R02", "R03", "R04", "R05", "R06", "R07", "R08"]
RULES: tuple[RuleID, ...] = ("R01", "R02", "R03", "R04", "R05", "R06", "R07", "R08")
type State = Literal["matched", "not_matched", "unknown", "not_applicable"]
type FileKind = Literal[
    "import", "tools", "audits", "qualifications", "candidates", "occurrences", "batch"
]


DISCOVERY_SCHEMA: Literal["1.4"] = "1.4"


class Record(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid", allow_inf_nan=False)
    schema_version: Literal["1.4"] = DISCOVERY_SCHEMA


class RunSettings(Record):
    resolver: ResolverConfig | None = None
    allow_network: bool = False
    website_timeout: Annotated[float, Field(gt=0, le=300)] = 180.0
    batch_timeout: Annotated[float, Field(gt=0, le=7200)] = 1800.0

    @model_validator(mode="after")
    def check_network(self) -> Self:
        if self.allow_network != (self.resolver is not None):
            raise ValueError("Supply both network opt-in and a resolver, or neither.")
        if self.allow_network:
            require_resolver(self.resolver, True)
        return self


class RunConfig(Record):
    settings: RunSettings
    market: Literal["PL"] = "PL"
    policy_version: Literal["1.0"] = "1.0"
    config_version: Literal["1.0"] = "1.0"
    tool_versions: dict[ToolID, Literal["0.1.0", "0.1.1"]] = Field(
        default_factory=TOOL_VERSIONS.copy
    )
    psl_version: str
    psl_sha256: Digest
    signature_version: Literal["1.1"] = "1.1"
    signature_sha256: Digest
    registry_version: Literal["1.0"] = "1.0"
    registry_sha256: Digest
    registry_access: Literal["unverified", "approved"]
    rules_version: Literal["1.2"] = "1.2"
    rules_sha256: Digest
    input_sha256: Digest
    input_bytes: Count
    environment: str
    tool_timeouts: dict[ToolID, float] = Field(default_factory=TIMEOUTS.copy)
    tool_caps: dict[ToolID, int] = Field(default_factory=TOOL_CAPS.copy)
    limits: dict[str, int] = Field(
        default_factory=lambda: {
            "occurrences": OCCURRENCE_CAP,
            "groups": GROUP_CAP,
            "hosts": HOST_CAP,
            "run_bytes": RUN_CAP,
            "batch_file_bytes": BATCH_CAP,
            "audit_file_bytes": REPORT_CAP,
            "website_interval_seconds": 1,
        }
    )
    config_sha256: Digest

    @staticmethod
    def digest(payload: object) -> str:
        return sha256(
            dumps(
                payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
            ).encode()
        ).hexdigest()

    @model_validator(mode="after")
    def verify_digest(self) -> Self:
        if (
            self.config_sha256
            != self.digest(self.model_dump(mode="json", exclude={"config_sha256"}))
            or self.tool_timeouts != TIMEOUTS
            or self.tool_caps != TOOL_CAPS
            or self.tool_versions != TOOL_VERSIONS
            or self.limits
            != type(self).model_fields["limits"].get_default(call_default_factory=True)
        ):
            raise ValueError("Unsupported or damaged run configuration.")
        return self


class ArtifactRef(Record):
    kind: FileKind
    identity: UUID
    sha256: Digest
    bytes: Annotated[int, Field(gt=0)]
    tool_id: ToolID | None = None
    tool_version: Literal["0.1.0", "0.1.1"] | None = None

    @model_validator(mode="after")
    def check_tool(self) -> Self:
        if (
            (self.kind == "tools") != (self.tool_id is not None)
            or (self.kind == "tools") != (self.tool_version is not None)
            or (self.tool_id is not None and self.tool_version != TOOL_VERSIONS[self.tool_id])
        ):
            raise ValueError("Tool reference requires tool ID and version.")
        return self


class Occurrence(Record):
    run_id: UUID
    seed_id: UUID
    group_id: str
    source_location: str
    ordinal: Count
    scope: Literal["eligible", "out_of_scope", "unknown_country"]
    identity_ref: ArtifactRef | None = None
    audit_id: UUID | None = None
    disposition: Disposition
    reason: str

    @model_validator(mode="after")
    def check_links(self) -> Self:
        unattempted = self.disposition in {
            "scope_excluded",
            "not_attempted_budget",
            "not_attempted_limit",
        }
        if (
            unattempted != (self.audit_id is None)
            or (unattempted and self.identity_ref is not None)
            or (self.identity_ref is not None and self.identity_ref.tool_id != "T01")
            or (self.disposition == "scope_excluded") != (self.scope == "out_of_scope")
            or (
                self.identity_ref is None
                and not unattempted
                and self.disposition != "identity_unresolved"
            )
        ):
            raise ValueError("Inconsistent occurrence links.")
        return self


class OccurrenceIndex(Record):
    run_id: UUID
    occurrences: tuple[Occurrence, ...]


class ToolSlot(Record):
    tool_id: ToolID
    state: Literal["executed", "skipped", "blocked_by_workflow", "failed_to_execute"]
    status: ToolStatus | None = None
    artifact: ArtifactRef | None = None
    reason: Annotated[str, Field(min_length=1, max_length=96)]
    observations_retained: bool = False
    duration_ms: Count = 0

    @model_validator(mode="after")
    def check_execution(self) -> Self:
        if self.state == "executed":
            if (
                self.artifact is None
                or self.artifact.tool_id != self.tool_id
                or self.status is None
            ):
                raise ValueError("Executed slot requires the original tool result.")
        elif self.status is not None or self.artifact is not None or self.observations_retained:
            raise ValueError("Unexecuted slot cannot reference a result.")
        return self


class EvidenceRef(Record):
    execution_id: UUID
    evidence_id: UUID
    probe_id: UUID | None = None
    hop_id: UUID | None = None
    attempt_id: UUID | None = None
    artifact_id: UUID | None = None
    query_id: UUID | None = None


class ScopedRule(Record):
    scope: WebHostname | None = None
    origin: WebOrigin | None = None
    state: State
    reason: str
    evidence: tuple[EvidenceRef, ...] = ()
    missing: tuple[str, ...] = ()
    review: bool = False
    opportunity: str | None = None

    @model_validator(mode="after")
    def check_evidence(self) -> Self:
        if self.origin is not None and self.origin.split("://", 1)[1] != self.scope:
            raise ValueError("Rule origin must match its hostname scope.")
        if self.state in {"matched", "not_matched"} and not self.evidence:
            raise ValueError("A decisive observation requires evidence.")
        if self.review and not (self.evidence or self.missing):
            raise ValueError("A review reason requires observation or an explicit limitation.")
        return self


class RuleResult(Record):
    rule_id: RuleID
    state: State
    scoped: tuple[ScopedRule, ...]

    @model_validator(mode="after")
    def check_state(self) -> Self:
        expected = next(
            (
                state
                for state in ("matched", "unknown", "not_matched")
                if any(item.state == state for item in self.scoped)
            ),
            "not_applicable",
        )
        if not self.scoped or self.state != expected:
            raise ValueError("Rule state does not reconcile with scope results.")
        return self


class Qualification(Record):
    run_id: UUID
    audit_id: UUID
    config_sha256: Digest
    rules_version: Literal["1.2"] = "1.2"
    rules_sha256: Digest
    evaluated_at: UtcDatetime
    status: Outcome
    rules: tuple[RuleResult, ...]
    limitations: tuple[str, ...]

    @model_validator(mode="after")
    def check_rules(self) -> Self:
        if tuple(rule.rule_id for rule in self.rules) != RULES:
            raise ValueError("Expected eight ordered rule results.")
        return self


type CandidateFailure = Literal["candidate_construction_failed", "candidate_size_limit"]
type ProcessingIssue = Literal[
    "candidate_construction_failed",
    "candidate_size_limit",
    "qualification_failed",
    "qualification_size_limit",
    "evidence_index_failed",
    "audit_construction_failed",
]


def missing_slots(slots: tuple[ToolSlot, ...]) -> tuple[str, ...]:
    return tuple(
        slot.tool_id + ":" + slot.reason
        for slot in slots
        if slot.status != ToolStatus.SUCCESS and not slot.observations_retained
    )


def incomplete_slots(slots: tuple[ToolSlot, ...]) -> tuple[str, ...]:
    return tuple(
        slot.tool_id + ":" + slot.reason for slot in slots if slot.status != ToolStatus.SUCCESS
    )


class AuditReport(Record):
    run_id: UUID
    audit_id: UUID
    config_sha256: Digest
    hostname: WebHostname | None
    registrable_domain: WebHostname | None
    first_seed_id: UUID
    status: Literal["complete", "partial", "invalid", "unresolved"]
    started_at: UtcDatetime
    finished_at: UtcDatetime
    duration_ms: Count
    slots: tuple[ToolSlot, ...]
    evidence_counts: dict[ToolID, Count]
    qualification: ArtifactRef
    executed_slots: Count
    completed_slots: Count
    missing_prerequisites: tuple[str, ...]
    incomplete_assessments: tuple[str, ...]
    processing_issues: tuple[ProcessingIssue, ...] = ()
    candidate_publication: Literal["not_applicable", "published", "failed"] = "not_applicable"

    @model_validator(mode="after")
    def check_audit(self) -> Self:
        has_identity = self.status in {"complete", "partial"}
        if (
            tuple(slot.tool_id for slot in self.slots) != TOOLS
            or has_identity != (self.hostname is not None and self.registrable_domain is not None)
            or (
                not has_identity
                and (self.hostname is not None or self.registrable_domain is not None)
            )
            or self.qualification.kind != "qualifications"
            or self.qualification.identity != self.audit_id
            or self.finished_at < self.started_at
            or self.executed_slots != sum(item.state == "executed" for item in self.slots)
            or self.completed_slots != sum(item.status == ToolStatus.SUCCESS for item in self.slots)
            or (
                has_identity
                and (self.status == "complete")
                != (self.completed_slots == len(TOOLS) and not self.processing_issues)
            )
            or self.missing_prerequisites != missing_slots(self.slots)
            or self.incomplete_assessments != incomplete_slots(self.slots)
            or self.evidence_counts.keys()
            != {item.tool_id for item in self.slots if item.state == "executed"}
            or len(set(self.processing_issues)) != len(self.processing_issues)
            or sum(issue.startswith("candidate_") for issue in self.processing_issues)
            != int(self.candidate_publication == "failed")
        ):
            raise ValueError("Inconsistent audit.")
        return self


class CandidateReport(Record):
    candidate_id: UUID
    run_id: UUID
    audit_id: UUID
    hostname: WebHostname
    qualification: ArtifactRef
    opportunities: tuple[ScopedRule, ...] = Field(min_length=1)
    unresolved_questions: tuple[str, ...]
    limitations: tuple[str, ...]

    @model_validator(mode="after")
    def check_candidate(self) -> Self:
        if (
            self.qualification.kind != "qualifications"
            or self.qualification.identity != self.audit_id
            or any(
                item.state != "matched" or item.opportunity is None or item.review
                for item in self.opportunities
            )
        ):
            raise ValueError("Inconsistent candidate report.")
        return self


type QuotaReason = Literal[
    "unsupported_registry",
    "registry_access_unverified",
    "registry_quota_unverified",
    "registry_access_denied",
    "registry_backoff_unknown",
    "registry_dispatch_unresolved",
    "registry_reservation_active",
    "registry_cooldown",
    "registry_quota_exhausted",
    "registry_reserved",
]
type QuotaStop = Literal[
    "registry_access_denied", "registry_backoff_unknown", "registry_dispatch_unresolved"
]
QUOTA_TRANSACTIONS: Literal[4] = 4


class QuotaDecision(Record):
    audit_id: UUID
    registry_id: Literal["nask-pl"] | None
    manifest_access: Literal["unverified", "approved"]
    manifest_version: Literal["1.0"]
    source: Annotated[str, Field(min_length=1, max_length=256)]
    policy_version: Annotated[str, Field(min_length=1, max_length=64)]
    decided_at: UtcDatetime
    elapsed_seconds: Annotated[float, Field(ge=0)]
    finished_seconds: Annotated[float, Field(ge=0)] | None = None
    reason: QuotaReason
    reserved_transactions: Literal[0, 4] = 0
    policy_transactions: Annotated[int, Field(gt=0)] | None = None
    policy_minimum_interval: Annotated[int, Field(ge=1, le=86400)] | None = None
    remaining: Count | None = None
    response_status: Annotated[int, Field(ge=200, le=599)] | None = None
    cooldown_seconds: Annotated[int, Field(ge=1, le=86400)] | None = None
    retry_after_seconds: Annotated[int, Field(ge=0, le=86400)] | None = None
    stop_reason: QuotaStop | None = None

    @model_validator(mode="after")
    def check_decision(self) -> Self:
        reserved = self.reason == "registry_reserved"
        policy = self.policy_transactions
        if (
            (self.registry_id is None) != (self.reason == "unsupported_registry")
            or reserved != (self.reserved_transactions == QUOTA_TRANSACTIONS)
            or (policy is None) != (self.policy_minimum_interval is None)
            or (policy is None) != (self.remaining is None)
            or (
                policy is not None
                and (
                    self.registry_id is None
                    or self.manifest_access != "approved"
                    or self.remaining is None
                    or self.remaining + self.reserved_transactions > policy
                )
            )
            or (
                self.reason
                not in {
                    "unsupported_registry",
                    "registry_access_unverified",
                    "registry_quota_unverified",
                }
            )
            != (policy is not None)
            or (
                self.registry_id is not None
                and (self.manifest_access == "unverified")
                != (self.reason == "registry_access_unverified")
            )
            or (
                self.finished_seconds is not None
                and (
                    not reserved
                    or self.finished_seconds < self.elapsed_seconds
                    or self.cooldown_seconds is None
                    or self.policy_minimum_interval is None
                    or self.cooldown_seconds < self.policy_minimum_interval
                )
            )
            or (
                self.retry_after_seconds is not None
                and (
                    self.response_status != 429
                    or self.cooldown_seconds is None
                    or self.cooldown_seconds < self.retry_after_seconds
                )
            )
            or (
                (self.response_status in {401, 403})
                != (self.stop_reason == "registry_access_denied")
            )
            or (
                (self.response_status == 429 and self.retry_after_seconds is None)
                != (self.stop_reason == "registry_backoff_unknown")
            )
            or (
                self.stop_reason == "registry_dispatch_unresolved"
                and self.response_status is not None
            )
            or (
                self.finished_seconds is None
                and (
                    self.cooldown_seconds is not None
                    or self.response_status is not None
                    or self.retry_after_seconds is not None
                    or self.stop_reason is not None
                )
            )
        ):
            raise ValueError("Inconsistent registry quota decision.")
        return self


class GroupReport(Record):
    group_id: str
    name: str
    accepted: Count
    dispositions: dict[Disposition, Count]
    audit_ids: tuple[UUID, ...]
    unique_valid: Count
    outcomes: dict[Outcome, Count]
    candidates: tuple[ArtifactRef, ...]
    candidate_publication_failed: Count

    @model_validator(mode="after")
    def reconcile(self) -> Self:
        if (
            sum(self.dispositions.values()) != self.accepted
            or set(self.outcomes) != set(OUTCOMES)
            or sum(self.outcomes.values()) != len(set(self.audit_ids))
            or len(set(self.audit_ids)) != len(self.audit_ids)
            or len(self.candidates) + self.candidate_publication_failed
            != self.outcomes["CANDIDATE"]
            or self.unique_valid > len(self.audit_ids)
        ):
            raise ValueError("Group counts do not reconcile.")
        return self


class BatchReport(Record):
    run_id: UUID
    config_sha256: Digest
    started_at: UtcDatetime
    finished_at: UtcDatetime
    duration_ms: Count
    state: Literal["completed", "partial", "empty"]
    imported: ArtifactRef
    occurrence_index: ArtifactRef
    groups: tuple[GroupReport, ...]
    audits: tuple[ArtifactRef, ...]
    qualifications: tuple[ArtifactRef, ...]
    candidates: tuple[ArtifactRef, ...]
    candidate_publication_failed: Count
    review_queue: tuple[ArtifactRef, ...]
    input_records: Count
    accepted: Count
    rejected: Count
    dispositions: dict[Disposition, Count]
    unique_valid: Count
    invalid: Count
    unresolved: Count
    outcomes: dict[Outcome, Count]
    slot_counts: dict[str, Count]
    reason_counts: dict[str, Count]
    missing_data_counts: dict[RuleID, Count]
    candidate_rate: Annotated[float, Field(ge=0, le=1)] | None
    candidate_numerator: Count
    candidate_denominator: Count
    registry_request_count: Count | None
    registry_reserved_transactions: Count
    quota: tuple[QuotaDecision, ...]

    @model_validator(mode="after")
    def reconcile(self) -> Self:
        ids = {ref.identity for ref in self.audits}
        counts: Counter[Disposition] = Counter()
        for group in self.groups:
            counts.update(group.dispositions)
        if (
            self.finished_at < self.started_at
            or self.input_records != self.accepted + self.rejected
            or sum(self.dispositions.values()) != self.accepted
            or counts != Counter(self.dispositions)
            or sum(group.accepted for group in self.groups) != self.accepted
            or len({group.group_id for group in self.groups}) != len(self.groups)
            or len(ids) != len(self.audits)
            or any(
                max(decision.elapsed_seconds, decision.finished_seconds or 0)
                > (self.duration_ms + 1) / 1000
                for decision in self.quota
            )
            or len({decision.audit_id for decision in self.quota}) != len(self.quota)
            or any(decision.audit_id not in ids for decision in self.quota)
            or any(
                decision.reserved_transactions and decision.finished_seconds is None
                for decision in self.quota
            )
            or self.registry_reserved_transactions
            != sum(decision.reserved_transactions for decision in self.quota)
            or self.registry_request_count != (None if self.registry_reserved_transactions else 0)
            or self.unique_valid + self.invalid + self.unresolved != len(ids)
            or {ref.identity for ref in self.qualifications} != ids
            or len(self.qualifications) != len(ids)
            or set(self.outcomes) != set(OUTCOMES)
            or sum(self.outcomes.values()) != len(ids)
            or self.invalid != self.outcomes["INVALID_TARGET"]
            or len(self.review_queue) != self.outcomes["REQUIRES_REVIEW"]
            or self.candidate_numerator != len(self.candidates) + self.candidate_publication_failed
            or self.candidate_numerator != self.outcomes["CANDIDATE"]
            or self.candidate_denominator != self.unique_valid
            or self.candidate_rate
            != (self.candidate_numerator / self.unique_valid if self.unique_valid else None)
            or sum(self.slot_counts.values()) != len(TOOLS) * len(ids)
            or sum(self.reason_counts.values()) != len(TOOLS) * len(ids)
            or any(not set(group.audit_ids) <= ids for group in self.groups)
        ):
            raise ValueError("Batch counts do not reconcile.")
        return self


class RunManifest(Record):
    run_id: UUID
    started_at: UtcDatetime
    config: RunConfig
    batch: ArtifactRef | None = None

    @model_validator(mode="after")
    def check_batch(self) -> Self:
        if self.batch is not None and (
            self.batch.kind != "batch" or self.batch.identity != self.run_id
        ):
            raise ValueError("Batch reference does not identify this run.")
        return self
