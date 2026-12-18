"""Offline replay of a complete private run with explicit provenance checks."""

from collections.abc import Callable
from pathlib import Path
from uuid import UUID

from pydantic import BaseModel

from ..models.domain import ValidatedDomain
from ..models.http import HTTPResult
from ..models.import_result import ImportResult
from ..models.registration import RegistrationToolResult
from ..models.signatures import SIGNATURE_SHA256
from ..models.technology import TechnologyResult
from ..models.tool import ToolStatus
from ..network import registry
from ..tools._offline_psl import PSL_SHA256, PSL_VERSION
from .contracts import (
    RUN_CAP,
    ArtifactRef,
    AuditReport,
    BatchReport,
    CandidateReport,
    FileKind,
    OccurrenceIndex,
    Qualification,
    RunManifest,
    ToolID,
)
from .observations import (
    Result,
    checked_result,
    evidence_counts,
    observations_retained,
    tool_reason,
    validate_rule_evidence,
)
from .qualification import RULES_SHA256, evaluate, incomplete_qualification, load_rules
from .quota import RegistryCoordinator
from .store import Store
from .workflow import CompletedAudit, _identity, expected_candidate, summarize


def validate_run(
    store: Store,
    manifest: RunManifest,
    batch_ref: ArtifactRef,
    *,
    observe: Callable[[AuditReport, dict[ToolID, Result]], None] | None = None,
    account_bytes: Callable[[int], None] | None = None,
) -> dict[UUID, Qualification]:
    config = manifest.config
    rules = load_rules()
    if (
        config.psl_version,
        config.psl_sha256,
        config.signature_sha256,
        config.registry_sha256,
        config.rules_sha256,
    ) != (PSL_VERSION, PSL_SHA256, SIGNATURE_SHA256, registry.MANIFEST_SHA256, RULES_SHA256):
        raise ValueError("Unsupported pinned run configuration.")
    registry_manifest = registry.load_manifest()
    if (config.registry_version, config.registry_access) != (
        registry_manifest.version,
        registry_manifest.access,
    ):
        raise ValueError("Registry run configuration disagrees with the pinned manifest.")
    elapsed_seconds = 0.0
    coordinator = RegistryCoordinator(lambda: elapsed_seconds)
    seen: set[tuple[FileKind, UUID]] = set()
    execution_ids: set[UUID] = set()
    size = len(manifest.model_dump_json().encode()) + 1
    if account_bytes is not None:
        account_bytes(size)

    def read(ref: ArtifactRef, kind: FileKind, identity: UUID) -> bytes:
        nonlocal size
        key = (kind, identity)
        if ref.kind != kind or ref.identity != identity or key in seen:
            raise ValueError("Unexpected or duplicate artifact reference.")
        size += ref.bytes
        if size > RUN_CAP:
            raise ValueError("Run exceeds aggregate storage limit.")
        if account_bytes is not None:
            account_bytes(ref.bytes)
        seen.add(key)
        return store.read(ref)

    def decode[M: BaseModel](ref: ArtifactRef, model: type[M], kind: FileKind, identity: UUID) -> M:
        return model.model_validate_json(read(ref, kind, identity))

    def tool(ref: ArtifactRef, expected: ToolID) -> Result:
        if ref.tool_id != expected:
            raise ValueError("Unexpected tool reference.")
        result = checked_result(expected, read(ref, "tools", ref.identity))
        if (
            result.execution_id != ref.identity
            or result.execution_id in execution_ids
            or result.tool_version != ref.tool_version
        ):
            raise ValueError("Unexpected execution reference.")
        execution_ids.add(result.execution_id)
        return result

    batch = decode(batch_ref, BatchReport, "batch", manifest.run_id)
    imported = decode(batch.imported, ImportResult, "import", batch.imported.identity)
    index = decode(batch.occurrence_index, OccurrenceIndex, "occurrences", manifest.run_id)
    if imported.run_id != batch.imported.identity or index.run_id != manifest.run_id:
        raise ValueError("Run and import identity mismatch.")
    members = [(group.group_id, seed) for group in imported.groups for seed in group.websites]
    if len(members) != len(index.occurrences) or len({seed.seed_id for _, seed in members}) != len(
        members
    ):
        raise ValueError("Occurrence membership does not reconcile.")

    candidate_refs = {ref.identity: ref for ref in batch.candidates}
    decisions = iter(batch.quota)
    decision = next(decisions, None)
    audits = {}
    hostnames = set()
    candidate_ids: set[UUID] = set()
    original_identity_inputs: dict[UUID, str] = {}
    for ref in batch.audits:
        audit = decode(ref, AuditReport, "audits", ref.identity)
        if (audit.audit_id, audit.run_id, audit.config_sha256) != (
            ref.identity,
            manifest.run_id,
            config.config_sha256,
        ):
            raise ValueError("Audit identity or configuration mismatch.")
        results = {}
        for slot in audit.slots:
            if slot.artifact is None:
                continue
            result = tool(slot.artifact, slot.tool_id)
            if (
                result.status != slot.status
                or tool_reason(result) != slot.reason
                or observations_retained(result) != slot.observations_retained
            ):
                raise ValueError("Slot does not match stored execution.")
            results[slot.tool_id] = result
        identity, host, domain = _identity(results.get("T01"))
        if (
            (audit.hostname, audit.registrable_domain) != (host, domain)
            or identity != ("valid" if audit.status in {"complete", "partial"} else audit.status)
            or (host is not None and host in hostnames)
        ):
            raise ValueError("Audit does not match canonical identity.")
        if host is not None:
            hostnames.add(host)
            initial = results["T01"].data
            assert isinstance(initial, ValidatedDomain)
            original_identity_inputs[audit.audit_id] = initial.original_input
        if (not config.settings.allow_network or host is None) and any(
            key != "T01" for key in results
        ):
            raise ValueError("Unexpected tool execution for this audit.")
        for tool_id, result in results.items():
            if tool_id == "T01":
                continue
            if tool_id != "T06" and result.target not in {host, "[redacted]"}:
                raise ValueError("Tool target mismatch.")
            data = result.data
            if data is not None:
                if not hasattr(data, "hostname") or (data.hostname, data.registrable_domain) != (
                    host,
                    domain,
                ):
                    raise ValueError("Tool observation identity mismatch.")
                if hasattr(data, "resolver") and data.resolver != config.settings.resolver:
                    raise ValueError("Tool resolver differs from run configuration.")
            if isinstance(data, TechnologyResult):
                source = results.get("T03")
                if (
                    source is None
                    or not isinstance(source.data, HTTPResult)
                    or (data.input_execution_id, data.input_status)
                    != (source.execution_id, source.status)
                ):
                    raise ValueError("Technology source execution mismatch.")
                artifacts = {item.artifact_id: item for item in source.data.artifacts}
                if not {item.artifact_id for item in data.artifacts} <= artifacts.keys():
                    raise ValueError("Technology references a missing artifact.")
                for item in data.artifacts:
                    original = artifacts[item.artifact_id]
                    if (
                        item.probe_id,
                        item.hop_id,
                        item.origin,
                        item.sha256,
                        item.observed_at,
                        item.truncated,
                    ) != (
                        original.probe_id,
                        original.hop_id,
                        original.final_origin,
                        original.sha256,
                        original.observed_at,
                        original.truncated,
                    ):
                        raise ValueError("Technology source artifact mismatch.")
        registry_slot = audit.slots[4]
        registration = results.get("T05")
        if decision is not None and decision.audit_id == audit.audit_id:
            if (
                domain is None
                or not config.settings.allow_network
                or decision.elapsed_seconds < elapsed_seconds
                or (
                    decision.finished_seconds is not None
                    and decision.finished_seconds - decision.elapsed_seconds
                    > (audit.duration_ms + 1) / 1000
                )
                or not audit.started_at <= decision.decided_at <= audit.finished_at
            ):
                raise ValueError("Registry decision is outside its audit's dispatch scope.")
            elapsed_seconds = decision.elapsed_seconds
            expected = coordinator.enter(
                audit.audit_id, registry_manifest, domain, decided_at=decision.decided_at
            )
            dispatched = expected.reason in {
                "registry_reserved",
                "registry_access_unverified",
                "unsupported_registry",
            }
            # A public evaluation can retain the authentic unverified-policy decision
            # while leaving T05 undispatched. Only zero-reservation policy stops qualify.
            policy_skip = (
                registry_manifest.access == "unverified"
                and expected.reason in {"registry_access_unverified", "unsupported_registry"}
                and registry_slot.state == "skipped"
                and registry_slot.reason == expected.reason
            )
            if (
                dispatched
                and registry_slot.state not in {"executed", "failed_to_execute"}
                and not (registry_slot.state == "skipped" and registry_slot.reason == "budget")
                and not policy_skip
            ) or (
                not dispatched
                and (registry_slot.state != "skipped" or registry_slot.reason != expected.reason)
            ):
                raise ValueError("Registry decision disagrees with the T05 slot.")
            if isinstance(registration, RegistrationToolResult) and registration.data is not None:
                data = registration.data
                if (
                    data.manifest_version != registry_manifest.version
                    or data.manifest_sha256 != registry.MANIFEST_SHA256
                    or data.registry_id != expected.registry_id
                    or data.source_origin
                    != (registry_manifest.origin if expected.registry_id else None)
                    or (
                        expected.reason == "registry_access_unverified"
                        and (
                            registration.status != ToolStatus.BLOCKED
                            or data.outcome != "blocked"
                            or data.error is None
                            or data.error.code != expected.reason
                            or data.hops
                        )
                    )
                    or (
                        expected.reason == "unsupported_registry"
                        and (
                            registration.status != ToolStatus.SKIPPED
                            or data.outcome != "unsupported"
                            or data.error is None
                            or data.error.code != expected.reason
                            or data.hops
                        )
                    )
                ):
                    raise ValueError("Registry observation disagrees with its policy decision.")
            if expected.reserved_transactions:
                if decision.finished_seconds is None:
                    raise ValueError("Reserved registry decision lacks a completion record.")
                elapsed_seconds = decision.finished_seconds
                expected = coordinator.leave(
                    registry_manifest,
                    expected,
                    registration if isinstance(registration, RegistrationToolResult) else None,
                )
            if decision != expected:
                raise ValueError("Registry quota provenance or reservation history disagrees.")
            decision = next(decisions, None)
        else:
            expected_skip = (
                registry_slot.state == "blocked_by_workflow"
                and not config.settings.allow_network
                and host is not None
                and registry_slot.reason == "network_opt_in_required"
            ) or (
                registry_slot.state == "skipped"
                and (
                    registry_slot.reason == "identity_" + identity
                    if host is None
                    else config.settings.allow_network
                    and registry_slot.reason in {"budget", "storage_limit"}
                )
            )
            if not expected_skip:
                raise ValueError("Registry slot is missing its batch quota decision.")
        if evidence_counts(results) != audit.evidence_counts:
            raise ValueError("Audit evidence counts mismatch.")
        qualification = decode(audit.qualification, Qualification, "qualifications", audit.audit_id)
        qualify_failed = "qualification_failed" in audit.processing_issues
        qualify_limited = "qualification_size_limit" in audit.processing_issues
        if qualify_failed and qualify_limited:
            raise ValueError("Inconsistent qualification recovery.")
        if qualify_failed or qualify_limited:
            replayed = incomplete_qualification(
                audit.run_id,
                audit.audit_id,
                config,
                audit.finished_at,
                identity,
                host,
                "qualification_failed" if qualify_failed else "qualification_size_limit",
            )
        else:
            replayed = evaluate(
                audit.run_id,
                audit.audit_id,
                config,
                audit.finished_at,
                identity,
                host,
                domain,
                results,
                rules,
                audit.slots[4].reason,
            )
        validate_rule_evidence(qualification, results)
        if replayed != qualification:
            raise ValueError("Qualification replay differs from persisted decision.")
        candidate_ref = candidate_refs.get(audit.audit_id)
        if (candidate_ref is not None) != (audit.candidate_publication == "published") or (
            replayed.status == "CANDIDATE"
        ) != (audit.candidate_publication in {"published", "failed"}):
            raise ValueError("Candidate artifact disagrees with qualification.")
        if candidate_ref:
            candidate = decode(candidate_ref, CandidateReport, "candidates", audit.audit_id)
            if candidate.candidate_id in candidate_ids or candidate != expected_candidate(
                audit, replayed, candidate.candidate_id
            ):
                raise ValueError("Candidate evidence or identity mismatch.")
            candidate_ids.add(candidate.candidate_id)
        audits[audit.audit_id] = CompletedAudit(ref, audit, replayed, candidate_ref)
        if observe is not None:
            observe(audit, results)

    linked: set[UUID] = set()
    for ordinal, (member, occurrence) in enumerate(zip(members, index.occurrences, strict=True)):
        group_id, seed = member
        if (
            occurrence.ordinal,
            occurrence.run_id,
            occurrence.group_id,
            occurrence.seed_id,
            occurrence.source_location,
        ) != (ordinal, manifest.run_id, group_id, seed.seed_id, seed.source_location):
            raise ValueError("Occurrence does not identify its source membership.")
        country = seed.country.strip().casefold() if seed.country else None
        scope = (
            "unknown_country"
            if country is None
            else "eligible"
            if country in {"pl", "pol", "poland", "polska"}
            else "out_of_scope"
        )
        if occurrence.scope != scope:
            raise ValueError("Occurrence scope differs from imported country.")
        if occurrence.audit_id is None:
            continue
        if occurrence.audit_id not in audits:
            raise ValueError("Occurrence references a missing audit.")
        audit = audits[occurrence.audit_id].report
        if occurrence.disposition == "reused_audit":
            if audit.audit_id not in linked or occurrence.identity_ref is None:
                raise ValueError("Reused audit must follow its owner.")
            duplicate = tool(occurrence.identity_ref, "T01")
            if (
                _identity(duplicate) != ("valid", audit.hostname, audit.registrable_domain)
                or not isinstance(duplicate.data, ValidatedDomain)
                or duplicate.data.original_input != seed.original_url
            ):
                raise ValueError("Reused occurrence identity mismatch.")
        else:
            disposition = {"invalid": "invalid_target", "unresolved": "identity_unresolved"}.get(
                audit.status, "audited_new"
            )
            if (
                audit.audit_id in linked
                or occurrence.seed_id != audit.first_seed_id
                or occurrence.identity_ref != audit.slots[0].artifact
                or occurrence.disposition != disposition
                or (
                    audit.hostname is not None
                    and original_identity_inputs[audit.audit_id] != seed.original_url
                )
            ):
                raise ValueError("Audit owner or identity reference mismatch.")
            linked.add(audit.audit_id)
    if linked != set(audits):
        raise ValueError("An audit is missing its owning occurrence.")
    if decision is not None:
        raise ValueError("Registry decisions do not follow the audit sequence.")
    if batch != summarize(
        manifest,
        imported,
        batch.imported,
        list(index.occurrences),
        audits,
        batch.quota,
        batch.occurrence_index,
        batch.finished_at,
        batch.duration_ms,
    ):
        raise ValueError("Batch and group memberships or counts do not reconcile.")
    return {identifier: item.qualification for identifier, item in audits.items()}


def replay(run_directory: Path, audit_id: UUID) -> Qualification:
    with Store.open(run_directory) as store:
        manifest = store.load_manifest()
        if manifest.batch is None or run_directory.name != str(manifest.run_id):
            raise ValueError("Expected a complete private run.")
        decisions = validate_run(store, manifest, manifest.batch)
        if audit_id not in decisions:
            raise ValueError("Unknown audit.")
        return decisions[audit_id]
