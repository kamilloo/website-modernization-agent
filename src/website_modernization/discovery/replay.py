"""Offline replay of a complete private run with explicit provenance checks."""

from pathlib import Path
from uuid import UUID

from pydantic import BaseModel

from ..models.domain import ValidatedDomain
from ..models.http import HTTPResult
from ..models.import_result import ImportResult
from ..models.signatures import SIGNATURE_SHA256
from ..models.technology import TechnologyResult
from ..network.registry import MANIFEST_SHA256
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
from .observations import Result, checked_result, evidence_reference
from .qualification import RULES_SHA256, evaluate, load_rules
from .store import Store
from .workflow import CompletedAudit, _identity, candidate_report, summarize


def validate_run(
    store: Store, manifest: RunManifest, batch_ref: ArtifactRef
) -> dict[UUID, Qualification]:
    config = manifest.config
    rules = load_rules()
    if (
        config.psl_version,
        config.psl_sha256,
        config.signature_sha256,
        config.registry_sha256,
        config.rules_sha256,
    ) != (PSL_VERSION, PSL_SHA256, SIGNATURE_SHA256, MANIFEST_SHA256, RULES_SHA256):
        raise ValueError("Unsupported pinned run configuration.")
    seen: set[tuple[FileKind, UUID]] = set()
    execution_ids: set[UUID] = set()
    size = len(manifest.model_dump_json().encode()) + 1

    def read(ref: ArtifactRef, kind: FileKind, identity: UUID) -> bytes:
        nonlocal size
        key = (kind, identity)
        if ref.kind != kind or ref.identity != identity or key in seen:
            raise ValueError("Unexpected or duplicate artifact reference.")
        size += ref.bytes
        if size > RUN_CAP:
            raise ValueError("Run exceeds aggregate storage limit.")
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
            if result.status != slot.status:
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
        evidence = tuple(
            evidence_reference(result.execution_id, item)
            for result in results.values()
            for item in result.evidence
        )
        if evidence != audit.evidence:
            raise ValueError("Audit evidence index mismatch.")
        qualification = decode(audit.qualification, Qualification, "qualifications", audit.audit_id)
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
        if replayed != qualification:
            raise ValueError("Qualification replay differs from persisted decision.")
        candidate_ref = candidate_refs.get(audit.audit_id)
        if (candidate_ref is not None) != (replayed.status == "CANDIDATE"):
            raise ValueError("Candidate artifact disagrees with qualification.")
        if candidate_ref:
            candidate = decode(candidate_ref, CandidateReport, "candidates", audit.audit_id)
            if candidate.candidate_id in candidate_ids or candidate != candidate_report(
                audit, replayed, candidate.candidate_id
            ):
                raise ValueError("Candidate evidence or identity mismatch.")
            candidate_ids.add(candidate.candidate_id)
        audits[audit.audit_id] = CompletedAudit(ref, audit, replayed, candidate_ref)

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
            expected = {"invalid": "invalid_target", "unresolved": "identity_unresolved"}.get(
                audit.status, "audited_new"
            )
            if (
                audit.audit_id in linked
                or occurrence.seed_id != audit.first_seed_id
                or occurrence.identity_ref != audit.slots[0].artifact
                or occurrence.disposition != expected
                or (
                    audit.hostname is not None
                    and original_identity_inputs[audit.audit_id] != seed.original_url
                )
            ):
                raise ValueError("Audit owner or identity reference mismatch.")
            linked.add(audit.audit_id)
    if linked != set(audits):
        raise ValueError("An audit is missing its owning occurrence.")
    if any(item.audit_id not in audits for item in batch.quota):
        raise ValueError("Registry decision references a missing audit.")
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
