"""Decode accepted tool envelopes and bind evidence to its enclosing execution."""

from dataclasses import dataclass
from re import fullmatch
from uuid import UUID

from pydantic import JsonValue

from ..models.dns import DNSResult
from ..models.domain import ValidatedDomain
from ..models.evidence import Evidence, EvidenceType, VerificationStatus
from ..models.http import HTTPResult
from ..models.registration import RegistrationToolResult
from ..models.technology import HTTPArtifactSource, TechnologyToolResult
from ..models.tls import TLSResult
from ..models.tool import ToolResult
from ..tools.technology_detector import _validate_http_evidence
from .contracts import TOOL_VERSIONS, EvidenceRef, Qualification, ToolID

type Result = (
    ToolResult[ValidatedDomain]
    | ToolResult[DNSResult]
    | ToolResult[HTTPResult]
    | ToolResult[TLSResult]
    | RegistrationToolResult
    | TechnologyToolResult
)

RESULT_TYPES: dict[ToolID, type[Result]] = {
    "T01": ToolResult[ValidatedDomain],
    "T02": ToolResult[DNSResult],
    "T03": HTTPArtifactSource,
    "T04": ToolResult[TLSResult],
    "T05": RegistrationToolResult,
    "T06": TechnologyToolResult,
}


def evidence_reference(execution_id: UUID, item: Evidence) -> EvidenceRef:
    identifiers = {}
    for key in ("probe_id", "hop_id", "attempt_id", "artifact_id", "query_id"):
        value = item.details.get(key)
        if isinstance(value, str):
            identifiers[key] = UUID(value)
    return EvidenceRef(
        execution_id=execution_id,
        evidence_id=item.evidence_id,
        probe_id=identifiers.get("probe_id"),
        hop_id=identifiers.get("hop_id"),
        attempt_id=identifiers.get("attempt_id"),
        artifact_id=identifiers.get("artifact_id"),
        query_id=identifiers.get("query_id"),
    )


def checked_result(tool: ToolID, raw: bytes) -> Result:
    result = RESULT_TYPES[tool].model_validate_json(raw)
    if result.tool_name != tool or result.tool_version != TOOL_VERSIONS[tool]:
        raise ValueError("Unexpected tool identity or version.")
    ids = {item.evidence_id for item in result.evidence}
    if len(ids) != len(result.evidence) or any(
        item.evidence_id in item.supporting_evidence_ids
        or not set(item.supporting_evidence_ids) <= ids
        for item in result.evidence
    ):
        raise ValueError("Inconsistent tool evidence links.")
    if isinstance(result, HTTPArtifactSource) and result.data is not None:
        _validate_http_evidence(
            result,
            {str(item.hop_id): item for item in result.data.artifacts},
            {item.evidence_id: item for item in result.evidence},
        )
    if isinstance(result.data, TLSResult):
        _validate_tls_evidence(result.data, result.evidence)
    if isinstance(result.data, DNSResult):
        _validate_dns_refs(result.data, result.evidence)
    return result


def _validate_tls_evidence(data: TLSResult, evidence: list[Evidence]) -> None:
    attempts = {
        str(attempt.attempt_id): (probe, attempt)
        for probe in data.probes
        for attempt in (probe.verified_attempt, probe.diagnostic_attempt)
        if attempt is not None
    }
    located: dict[tuple[str, str], Evidence] = {}
    for item in evidence:
        attempt_id = item.details.get("attempt_id")
        if not isinstance(attempt_id, str) or attempt_id not in attempts:
            raise ValueError("TLS evidence has no enclosing attempt.")
        probe, attempt = attempts[attempt_id]
        certificate = attempt.certificate
        peer = attempt.peer
        facts: dict[str, JsonValue] = {
            "tls.handshake_completed": attempt.tls_handshake_completed,
            "tls.verification_passed": attempt.verification_passed,
            "tls.verify_reason": attempt.verify_reason,
            "tls.negotiated_version": attempt.negotiated_version,
            "tls.cipher": attempt.cipher,
            "tls.certificate.sha256": certificate.sha256 if certificate else None,
            "tls.certificate.not_before": (
                certificate.not_before.isoformat()
                if certificate and certificate.not_before
                else None
            ),
            "tls.certificate.not_after": (
                certificate.not_after.isoformat() if certificate and certificate.not_after else None
            ),
            "tls.certificate.days_until_expiry": certificate.days_until_expiry
            if certificate
            else None,
            "tls.certificate.expired": certificate.is_expired if certificate else None,
        }
        details: dict[str, JsonValue] = {
            "probe_id": str(probe.probe_id),
            "observation_id": attempt_id,
            "attempt_id": attempt_id,
            "t01_execution_id": str(data.t01_execution_id),
            "policy_version": data.policy_version,
            "config_version": data.config_version,
            "resolver_address": data.resolver.address,
            "resolver_port": data.resolver.port,
            "resolver_source": data.resolver.source,
            "tls_policy_version": attempt.tls_policy_version,
            "trust_store_version": attempt.trust_store_version,
            "trust_store_sha256": attempt.trust_store_sha256,
            "resolution_id": str(peer.resolution_id) if peer else None,
            "query_ids": [str(value) for value in peer.query_ids] if peer else None,
            "peer_ip": peer.peer_ip if peer else None,
            "peer_port": peer.peer_port if peer else None,
            "mode": attempt.mode,
            "trust_store": attempt.trust_store,
        }
        key = (attempt_id, item.attribute)
        value = facts.get(item.attribute)
        inferred = item.attribute in {
            "tls.certificate.days_until_expiry",
            "tls.certificate.expired",
        }
        kind = (
            EvidenceType.UNKNOWN
            if value is None
            else EvidenceType.INFERRED
            if inferred
            else EvidenceType.OBSERVED
        )
        verification = (
            VerificationStatus.VERIFIED
            if item.attribute == "tls.verification_passed" and value is True
            else VerificationStatus.UNVERIFIED
        )
        if (
            item.attribute not in facts
            or key in located
            or type(item.value) is not type(value)
            or item.value != value
            or item.details != details
            or item.source != "T04"
            or item.subject != probe.hostname
            or item.observed_at != attempt.observed_at
            or item.evidence_type != kind
            or item.verification_status != verification
        ):
            raise ValueError("TLS evidence provenance or value does not reconcile.")
        located[key] = item
    for (attempt_id, _), item in located.items():
        end = located.get((attempt_id, "tls.certificate.not_after"))
        expected = [end.evidence_id] if item.evidence_type == EvidenceType.INFERRED and end else []
        if item.supporting_evidence_ids != expected:
            raise ValueError("TLS evidence supports an inconsistent inference.")


def _validate_dns_refs(data: DNSResult, evidence: list[Evidence]) -> None:
    queries = {str(item.query_id): item for item in data.queries}
    for item in evidence:
        if item.attribute == "dns.inventory_complete":
            if (
                item.details.get("t01_execution_id") != str(data.t01_execution_id)
                or item.subject != data.hostname
                or item.source != "T02"
            ):
                raise ValueError("DNS inventory evidence identity mismatch.")
            continue
        query_id = item.details.get("query_id")
        query = queries.get(query_id) if isinstance(query_id, str) else None
        if (
            query is None
            or item.subject != query.qname
            or item.details.get("resolver") != query.resolver.address
            or item.details.get("qtype") != query.qtype.value
            or item.observed_at != (query.observed_at or query.queried_at)
        ):
            raise ValueError("DNS evidence has no enclosing query.")


@dataclass(frozen=True)
class EvidenceIndex:
    execution_id: UUID
    evidence: tuple[Evidence, ...]

    @classmethod
    def from_result(cls, result: Result | None) -> "EvidenceIndex | None":
        return cls(result.execution_id, tuple(result.evidence)) if result is not None else None


def observations_retained(result: Result) -> bool:
    if isinstance(result, RegistrationToolResult):
        return result.data is not None and bool(result.data.hops)
    return result.data is not None or bool(result.evidence)


def tool_reason(result: Result) -> str:
    reason = result.errors[0].code if result.errors else "tool_returned"
    return reason if fullmatch(r"[a-z0-9_]{1,96}", reason) else "tool_error_detail_retained"


def evidence_counts(results: dict[ToolID, Result]) -> dict[ToolID, int]:
    return {tool: len(result.evidence) for tool, result in results.items()}


def validate_rule_evidence(qualification: Qualification, results: dict[ToolID, Result]) -> None:
    references = {
        ref for rule in qualification.rules for row in rule.scoped for ref in row.evidence
    }
    wanted = {(ref.execution_id, ref.evidence_id) for ref in references}
    located = {
        evidence_reference(result.execution_id, item)
        for result in results.values()
        for item in result.evidence
        if (result.execution_id, item.evidence_id) in wanted
    }
    if located != references:
        raise ValueError("Qualification references evidence outside its tool observations.")
