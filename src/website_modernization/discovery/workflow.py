"""Sequential UC-001 composition. All network operations belong to the tools."""

from collections import Counter
from collections.abc import Callable
from concurrent.futures import CancelledError
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from platform import python_version, system
from time import monotonic, sleep
from typing import Literal
from uuid import UUID, uuid4

from ..models.dns import DNSRequest
from ..models.domain import ValidatedDomain
from ..models.http import HTTPRequest
from ..models.import_result import ImportResult
from ..models.registration import RegistrationRequest, RegistrationToolResult
from ..models.signatures import SIGNATURE_SHA256
from ..models.technology import HTTPArtifactSource, TechnologyRequest
from ..models.tls import TLSRequest
from ..models.tool import ToolRequest, ToolStatus
from ..models.website import WebsiteSeed
from ..network import registry
from ..network.budget import Budget
from ..supply.manual_importer import ManualImporter, read_input
from ..tools._offline_psl import PSL_SHA256, PSL_VERSION
from ..tools.dns_checker import DNSChecker
from ..tools.domain_validator import DomainValidator
from ..tools.http_checker import HTTPChecker
from ..tools.registration_checker import RegistrationChecker
from ..tools.technology_detector import TechnologyDetector
from ..tools.tls_checker import TLSChecker
from .contracts import (
    BATCH_CAP,
    GROUP_CAP,
    HOST_CAP,
    OCCURRENCE_CAP,
    OUTCOMES,
    REPORT_CAP,
    RULES,
    RUN_CAP,
    TIMEOUTS,
    TOOL_CAPS,
    TOOLS,
    ArtifactRef,
    AuditReport,
    BatchReport,
    CandidateFailure,
    CandidateReport,
    GroupReport,
    Occurrence,
    OccurrenceIndex,
    Outcome,
    ProcessingIssue,
    Qualification,
    QuotaDecision,
    RunConfig,
    RunManifest,
    RunSettings,
    ToolID,
    ToolSlot,
    incomplete_slots,
    missing_slots,
)
from .observations import (
    Result,
    checked_result,
    evidence_counts,
    observations_retained,
    tool_reason,
    validate_rule_evidence,
)
from .qualification import RULES_SHA256, RuleConfig, evaluate, incomplete_qualification, load_rules
from .quota import RegistryCoordinator, permits_undispatched_t05
from .store import Store, reference, serialize


@dataclass(frozen=True)
class CompletedAudit:
    ref: ArtifactRef
    report: AuditReport
    qualification: Qualification
    candidate: ArtifactRef | None


def configuration(
    raw: bytes, settings: RunSettings, manifest: registry.RegistryManifest
) -> RunConfig:
    fields = {
        name: field.get_default(call_default_factory=True)
        for name, field in RunConfig.model_fields.items()
        if not field.is_required()
    }
    fields.update(
        settings=settings.model_dump(mode="json"),
        psl_version=PSL_VERSION,
        psl_sha256=PSL_SHA256,
        signature_sha256=SIGNATURE_SHA256,
        registry_sha256=registry.MANIFEST_SHA256,
        registry_access=manifest.access,
        rules_sha256=RULES_SHA256,
        input_sha256=sha256(raw).hexdigest(),
        input_bytes=len(raw),
        environment=f"{system()} CPython {python_version()}",
    )
    fields["config_sha256"] = RunConfig.digest(fields)
    # The canonical digest is calculated over the JSON representation.
    import json

    return RunConfig.model_validate_json(json.dumps(fields, allow_nan=False))


def _skip(tool: ToolID, reason: str) -> ToolSlot:
    return ToolSlot(tool_id=tool, state="skipped", reason=reason)


def _identity(
    result: Result | None,
) -> tuple[Literal["valid", "invalid", "unresolved"], str | None, str | None]:
    if result is None or not isinstance(result.data, ValidatedDomain):
        return "unresolved", None, None
    if not result.data.is_valid:
        return "invalid", None, None
    if (
        not result.data.hostname
        or not result.data.registrable_domain
        or result.status != ToolStatus.SUCCESS
    ):
        return "unresolved", None, None
    return "valid", result.data.hostname, result.data.registrable_domain


def _terminal_problem(slot: ToolSlot) -> bool:
    return (
        slot.state == "failed_to_execute"
        or slot.reason in {"budget", "storage_limit"}
        or slot.status in {ToolStatus.TIMEOUT, ToolStatus.FAILED, ToolStatus.PARTIAL}
        or (
            slot.status == ToolStatus.BLOCKED
            and slot.reason
            not in {"registry_access_unverified", "registry_access_denied", "destination_denied"}
        )
        or slot.reason == "policy_blocked_approved_registry"
    )


def expected_candidate(
    audit: AuditReport, qualification: Qualification, candidate_id: UUID
) -> CandidateReport:
    if qualification.status != "CANDIDATE" or audit.hostname is None:
        raise ValueError("Candidate requires a supported qualification and hostname.")
    return CandidateReport(
        candidate_id=candidate_id,
        audit_id=audit.audit_id,
        run_id=audit.run_id,
        hostname=audit.hostname,
        qualification=audit.qualification,
        opportunities=tuple(
            item
            for rule in qualification.rules
            for item in rule.scoped
            if item.opportunity is not None and item.state == "matched"
        ),
        unresolved_questions=(
            "domain_renewal",
            "email_and_backend_dependencies",
            "functional_dependencies",
            "actual_costs",
            "owner_requirements",
        ),
        limitations=qualification.limitations,
    )


def candidate_report(
    audit: AuditReport, qualification: Qualification, candidate_id: UUID
) -> CandidateReport:
    return expected_candidate(audit, qualification, candidate_id)


def build_audit(fields: dict[str, object]) -> AuditReport:
    return AuditReport.model_validate(fields)


class Discovery:
    def __init__(
        self,
        store: Store,
        manifest: RunManifest,
        registry_manifest: registry.RegistryManifest,
        rules: RuleConfig,
        clock: Callable[[], float],
        wait: Callable[[float], None],
        started: float,
        *,
        dispatch_registration: bool = True,
    ) -> None:
        self.dispatch_registration = dispatch_registration
        self.store = store
        self.manifest = manifest
        self.registry_manifest = registry_manifest
        self.rules = rules
        self.clock = clock
        self.wait = wait
        self.started = started
        self.config = manifest.config
        self.settings = self.config.settings
        self.batch = Budget(started + self.settings.batch_timeout, clock)
        self.next_website = started
        self.coordinator = RegistryCoordinator(clock)
        self.quota: list[QuotaDecision] = []
        self.audits: dict[UUID, CompletedAudit] = {}
        self.hosts: dict[str, UUID] = {}

    def execute(
        self, tool: ToolID, call: Callable[[float], Result], budget: Budget, reserve: int
    ) -> tuple[ToolSlot, Result | None]:
        if self.store.bytes + TOOL_CAPS[tool] + reserve > RUN_CAP:
            return _skip(tool, "storage_limit"), None
        started = self.clock()
        remaining = min(TIMEOUTS[tool], budget.remaining())
        if not remaining:
            return _skip(tool, "budget"), None
        try:
            result = call(remaining)
            raw = serialize(result)
            if len(raw) > TOOL_CAPS[tool]:
                raise ValueError("Tool output exceeded its bound.")
            normalized = checked_result(tool, raw)
        except CancelledError:
            raise
        except Exception:
            return ToolSlot(
                tool_id=tool,
                state="failed_to_execute",
                reason="tool_execution_error",
                duration_ms=self.elapsed(started),
            ), None
        artifact = self.store.write("tools", result.execution_id, result, tool, raw=raw)
        # Error codes come from the tool, never arbitrary exception text.
        return ToolSlot(
            tool_id=tool,
            state="executed",
            artifact=artifact,
            status=result.status,
            observations_retained=observations_retained(normalized),
            reason=tool_reason(normalized),
            duration_ms=self.elapsed(started),
        ), normalized

    def elapsed(self, start: float) -> int:
        return int(max(0.0, self.clock() - start) * 1000)

    def valid_slots(
        self,
        host: str,
        domain: str,
        audit_id: UUID,
        budget: Budget,
        reserve: int,
        slots: list[ToolSlot],
        results: dict[ToolID, Result],
    ) -> None:
        if not self.settings.allow_network:
            slots.extend(
                ToolSlot(
                    tool_id=tool, state="blocked_by_workflow", reason="network_opt_in_required"
                )
                for tool in TOOLS[1:5]
            )
            slots.append(_skip("T06", "missing_http_artifacts"))
            return
        delay = self.next_website - self.clock()
        if delay > 0 and delay < budget.remaining():
            self.wait(delay)
        if self.clock() < self.next_website or not budget.remaining():
            slots.extend(_skip(tool, "budget") for tool in TOOLS[1:])
            return
        self.next_website = self.clock() + 1.0
        resolver = self.settings.resolver

        def dns(timeout: float) -> Result:
            return DNSChecker().execute(
                DNSRequest(target=host, timeout=timeout, resolver=resolver, allow_network=True)
            )

        def http(timeout: float) -> Result:
            return HTTPChecker().execute(
                HTTPRequest(target=host, timeout=timeout, resolver=resolver, allow_network=True)
            )

        def tls(timeout: float) -> Result:
            return TLSChecker().execute(
                TLSRequest(target=host, timeout=timeout, resolver=resolver, allow_network=True)
            )

        calls: tuple[tuple[ToolID, Callable[[float], Result]], ...] = (
            ("T02", dns),
            ("T03", http),
            ("T04", tls),
        )
        for tool, call in calls:
            slot, result = self.execute(tool, call, budget, reserve)
            slots.append(slot)
            if result is not None:
                results[tool] = result

        def registration(timeout: float) -> RegistrationToolResult:
            return RegistrationChecker().execute(
                RegistrationRequest(
                    target=host, timeout=timeout, resolver=resolver, allow_network=True
                )
            )

        if not budget.remaining():
            slots.append(_skip("T05", "budget"))
        elif self.store.bytes + TOOL_CAPS["T05"] + reserve > RUN_CAP:
            slots.append(_skip("T05", "storage_limit"))
        else:
            decision = self.coordinator.enter(audit_id, self.registry_manifest, domain)
            result = None
            if not self.dispatch_registration:
                if not permits_undispatched_t05(decision):
                    raise ValueError("Cannot omit T05 without a zero-reservation policy decision.")
                slot = _skip("T05", decision.reason)
            elif decision.reason in {
                "registry_reserved",
                "registry_access_unverified",
                "unsupported_registry",
            }:
                slot, result = self.execute("T05", registration, budget, reserve)
            else:
                slot = _skip("T05", decision.reason)
            observed = result if isinstance(result, RegistrationToolResult) else None
            self.quota.append(self.coordinator.leave(self.registry_manifest, decision, observed))
            slots.append(slot)
            if observed is not None:
                results["T05"] = observed

        source = results.get("T03")
        if not budget.remaining():
            slots.append(_skip("T06", "budget"))
        elif (
            not isinstance(source, HTTPArtifactSource)
            or not source.data
            or not source.data.artifacts
        ):
            slots.append(_skip("T06", "missing_http_artifacts"))
        else:
            slot, result = self.execute(
                "T06",
                lambda timeout: TechnologyDetector().execute(
                    TechnologyRequest(source=source, timeout=timeout)
                ),
                budget,
                reserve,
            )
            slots.append(slot)
            if result is not None:
                results["T06"] = result

    def occurrence(self, seed: WebsiteSeed, group_id: str, ordinal: int) -> Occurrence:
        run_id = self.manifest.run_id
        country = seed.country.strip().casefold() if seed.country else None
        scope: Literal["eligible", "out_of_scope", "unknown_country"] = (
            "unknown_country"
            if country is None
            else "eligible"
            if country in {"pl", "pol", "poland", "polska"}
            else "out_of_scope"
        )
        base = Occurrence(
            run_id=run_id,
            seed_id=seed.seed_id,
            group_id=group_id,
            source_location=seed.source_location,
            ordinal=ordinal,
            scope=scope,
            disposition="scope_excluded" if scope == "out_of_scope" else "not_attempted_budget",
            reason="country_out_of_scope" if scope == "out_of_scope" else "budget",
        )
        if scope == "out_of_scope" or not self.batch.remaining():
            return base
        # Final index, batch and manifest plus the active audit, qualification and candidate.
        reserve = 3 * BATCH_CAP + 3 * REPORT_CAP
        if len(self.hosts) >= HOST_CAP or self.store.bytes + reserve + TOOL_CAPS["T01"] > RUN_CAP:
            return base.model_copy(
                update={"disposition": "not_attempted_limit", "reason": "run_limit"}
            )
        started = self.clock()
        started_at = datetime.now(UTC)
        budget = self.batch.limit(self.settings.website_timeout)
        slot, result = self.execute(
            "T01",
            lambda timeout: DomainValidator().execute(
                ToolRequest(
                    target=seed.original_url,
                    timeout=timeout,
                    policy_version="1.0",
                    config_version="1.0",
                )
            ),
            budget,
            reserve,
        )
        if result is None and slot.state == "skipped":
            return base
        identity, host, domain = _identity(result)
        if host is not None and host in self.hosts:
            return base.model_copy(
                update={
                    "disposition": "reused_audit",
                    "reason": "canonical_hostname",
                    "identity_ref": slot.artifact,
                    "audit_id": self.hosts[host],
                }
            )
        audit_id = uuid4()
        slots = [slot]
        results: dict[ToolID, Result] = {"T01": result} if result is not None else {}
        if host is not None and domain is not None:
            self.valid_slots(host, domain, audit_id, budget, reserve, slots, results)
            self.hosts[host] = audit_id
        else:
            slots.extend(_skip(tool, "identity_" + identity) for tool in TOOLS[1:])
        finished = datetime.now(UTC)
        issues: list[ProcessingIssue] = []
        qualification_issue: ProcessingIssue | None = None
        try:
            qualification = evaluate(
                run_id,
                audit_id,
                self.config,
                finished,
                identity,
                host,
                domain,
                results,
                self.rules,
                slots[4].reason,
            )
            validate_rule_evidence(qualification, results)
            if len(serialize(qualification)) > REPORT_CAP:
                qualification_issue = "qualification_size_limit"
        except CancelledError:
            raise
        except Exception:
            qualification_issue = "qualification_failed"
        if qualification_issue is not None:
            issues.append(qualification_issue)
            qualification = incomplete_qualification(
                run_id,
                audit_id,
                self.config,
                finished,
                identity,
                host,
                qualification_issue,
            )
        try:
            counts = evidence_counts(results)
        except CancelledError:
            raise
        except Exception:
            issues.append("evidence_index_failed")
            counts = {tool: len(item.evidence) for tool, item in results.items()}
        qualification_raw = serialize(qualification)
        qual_ref = reference("qualifications", audit_id, qualification_raw)
        ordered_slots = tuple(slots)
        fields: dict[str, object] = dict(
            run_id=run_id,
            audit_id=audit_id,
            config_sha256=self.config.config_sha256,
            hostname=host,
            registrable_domain=domain,
            first_seed_id=seed.seed_id,
            status=identity
            if identity != "valid"
            else "complete"
            if not issues and all(item.status == ToolStatus.SUCCESS for item in slots)
            else "partial",
            started_at=started_at,
            finished_at=finished,
            duration_ms=self.elapsed(started),
            slots=ordered_slots,
            qualification=qual_ref,
            evidence_counts=counts,
            executed_slots=sum(item.state == "executed" for item in slots),
            completed_slots=sum(item.status == ToolStatus.SUCCESS for item in slots),
            missing_prerequisites=missing_slots(ordered_slots),
            incomplete_assessments=incomplete_slots(ordered_slots),
            processing_issues=tuple(issues),
            candidate_publication="published"
            if qualification.status == "CANDIDATE"
            else "not_applicable",
        )
        try:
            report = build_audit(fields)
        except CancelledError:
            raise
        except Exception:
            # Retry pure construction with the same observations and explicit degraded status.
            issues.append("audit_construction_failed")
            fields["processing_issues"] = tuple(issues)
            if identity == "valid":
                fields["status"] = "partial"
            report = AuditReport.model_validate(fields)
        prepared = None
        if qualification.status == "CANDIDATE":
            candidate_id = uuid4()
            failure: CandidateFailure = "candidate_construction_failed"
            for _ in range(2):
                try:
                    document = candidate_report(report, qualification, candidate_id)
                    raw = serialize(document)
                    if len(raw) > REPORT_CAP:
                        failure = "candidate_size_limit"
                        continue
                    checked = CandidateReport.model_validate_json(raw)
                    if checked != document or checked != expected_candidate(
                        report, qualification, candidate_id
                    ):
                        raise ValueError("Candidate evidence or identity mismatch.")
                    prepared = (checked, raw)
                    break
                except CancelledError:
                    raise
                except Exception:
                    failure = "candidate_construction_failed"
            if prepared is None:
                fields.update(
                    status="partial",
                    processing_issues=(*issues, failure),
                    candidate_publication="failed",
                )
                report = AuditReport.model_validate(fields)
        audit_raw = serialize(report)
        self.store.write("qualifications", audit_id, qualification, raw=qualification_raw)
        ref = self.store.write("audits", audit_id, report, raw=audit_raw)
        candidate = None
        if prepared is not None:
            document, raw = prepared
            candidate = self.store.write("candidates", audit_id, document, raw=raw)
        self.audits[audit_id] = CompletedAudit(ref, report, qualification, candidate)
        return base.model_copy(
            update={
                "disposition": {
                    "valid": "audited_new",
                    "invalid": "invalid_target",
                    "unresolved": "identity_unresolved",
                }[identity],
                "reason": slot.reason,
                "identity_ref": slot.artifact,
                "audit_id": audit_id,
            }
        )

    def run(self, imported: ImportResult, import_ref: ArtifactRef) -> BatchReport:
        occurrences: list[Occurrence] = []
        for group in imported.groups:
            for seed in group.websites:
                occurrences.append(self.occurrence(seed, group.group_id, len(occurrences)))
        return summarize(
            self.manifest,
            imported,
            import_ref,
            occurrences,
            self.audits,
            tuple(self.quota),
            self.store.write(
                "occurrences",
                self.manifest.run_id,
                OccurrenceIndex(run_id=self.manifest.run_id, occurrences=tuple(occurrences)),
            ),
            datetime.now(UTC),
            self.elapsed(self.started),
        )


def outcome_counts(audits: list[CompletedAudit]) -> dict[Outcome, int]:
    counts = Counter(item.qualification.status for item in audits)
    return {outcome: counts[outcome] for outcome in OUTCOMES}


def summarize(
    manifest: RunManifest,
    imported: ImportResult,
    import_ref: ArtifactRef,
    occurrences: list[Occurrence],
    audits: dict[UUID, CompletedAudit],
    quota: tuple[QuotaDecision, ...],
    occurrence_ref: ArtifactRef,
    finished: datetime,
    duration: int,
) -> BatchReport:
    group_reports = []
    for group in imported.groups:
        members = [item for item in occurrences if item.group_id == group.group_id]
        linked = tuple(
            dict.fromkeys(item.audit_id for item in members if item.audit_id is not None)
        )
        selected = [audits[identifier] for identifier in linked]
        group_reports.append(
            GroupReport(
                group_id=group.group_id,
                name=group.name,
                accepted=len(members),
                dispositions=dict(Counter(item.disposition for item in members)),
                audit_ids=linked,
                unique_valid=sum(item.report.hostname is not None for item in selected),
                outcomes=outcome_counts(selected),
                candidates=tuple(item.candidate for item in selected if item.candidate is not None),
                candidate_publication_failed=sum(
                    item.report.candidate_publication == "failed" for item in selected
                ),
            )
        )
    all_audits = list(audits.values())
    candidates = tuple(item.candidate for item in all_audits if item.candidate is not None)
    qualified = sum(item.qualification.status == "CANDIDATE" for item in all_audits)
    valid = sum(item.report.hostname is not None for item in all_audits)
    partial = (
        bool(imported.rejected_records)
        or any(item.report.processing_issues for item in all_audits)
        or any(
            item.disposition in {"not_attempted_budget", "not_attempted_limit"}
            for item in occurrences
        )
        or any(
            _terminal_problem(slot)
            for item in all_audits
            for slot in item.report.slots
            if item.report.status != "invalid"
        )
    )
    return BatchReport(
        run_id=manifest.run_id,
        config_sha256=manifest.config.config_sha256,
        started_at=manifest.started_at,
        finished_at=finished,
        duration_ms=duration,
        state="partial" if partial else "completed" if occurrences else "empty",
        imported=import_ref,
        occurrence_index=occurrence_ref,
        groups=tuple(group_reports),
        audits=tuple(item.ref for item in all_audits),
        qualifications=tuple(item.report.qualification for item in all_audits),
        candidates=candidates,
        candidate_publication_failed=qualified - len(candidates),
        review_queue=tuple(
            item.report.qualification
            for item in all_audits
            if item.qualification.status == "REQUIRES_REVIEW"
        ),
        input_records=imported.counts.input_records,
        rejected=imported.counts.rejected_records,
        accepted=len(occurrences),
        dispositions=dict(Counter(item.disposition for item in occurrences)),
        unique_valid=valid,
        invalid=sum(item.report.status == "invalid" for item in all_audits),
        unresolved=sum(item.report.status == "unresolved" for item in all_audits),
        outcomes=outcome_counts(all_audits),
        slot_counts=dict(
            Counter(
                slot.tool_id + ":" + (slot.status.value if slot.status else slot.state)
                for item in all_audits
                for slot in item.report.slots
            )
        ),
        reason_counts=dict(
            Counter(
                slot.tool_id + ":" + slot.reason
                for item in all_audits
                for slot in item.report.slots
            )
        ),
        missing_data_counts={
            rule: sum(
                result.state == "unknown"
                for item in all_audits
                for result in item.qualification.rules
                if result.rule_id == rule
            )
            for rule in RULES
        },
        candidate_rate=qualified / valid if valid else None,
        candidate_numerator=qualified,
        candidate_denominator=valid,
        registry_reserved_transactions=sum(item.reserved_transactions for item in quota),
        registry_request_count=None if any(item.reserved_transactions for item in quota) else 0,
        quota=quota,
    )


def discover(
    input_path: Path,
    output: Path,
    settings: RunSettings,
    *,
    clock: Callable[[], float] = monotonic,
    wait: Callable[[float], None] = sleep,
    dispatch_registration: bool = True,
) -> BatchReport:
    started = clock()
    started_at = datetime.now(UTC)
    raw = read_input(input_path)
    imported = ManualImporter().parse(raw, input_path.suffix)
    manifest = registry.load_manifest()
    if not dispatch_registration and manifest.access != "unverified":
        raise ValueError("Public evaluation requires the unverified registry policy.")
    rules = load_rules()
    config = configuration(raw, settings, manifest)
    run = RunManifest(run_id=uuid4(), started_at=started_at, config=config)
    with Store.create(output, run.run_id) as store:
        store.manifest(run)
        import_ref = store.write("import", imported.run_id, imported)
        if imported.counts.accepted_records > OCCURRENCE_CAP or len(imported.groups) > GROUP_CAP:
            raise ValueError("Discovery input exceeds group or occurrence limit.")
        batch = Discovery(
            store,
            run,
            manifest,
            rules,
            clock,
            wait,
            started,
            dispatch_registration=dispatch_registration,
        ).run(imported, import_ref)
        batch_ref = store.write("batch", run.run_id, batch)
        from .replay import validate_run

        finished = run.model_copy(update={"batch": batch_ref})
        validate_run(store, finished, batch_ref)
        store.manifest(finished)
        return batch
