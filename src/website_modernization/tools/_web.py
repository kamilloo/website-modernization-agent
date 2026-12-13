from collections.abc import Mapping, Sequence
from concurrent.futures import CancelledError
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, JsonValue

from ..models.evidence import Evidence, EvidenceType, VerificationStatus
from ..models.tool import ToolError, ToolRequest, ToolResult, ToolStatus
from ..models.web import PeerObservation, ProbeStatus, WebProbe, WebRequest, web_hosts
from ..network.budget import Budget
from ..network.destination import DestinationAuthorizer
from ..network.policy import (
    CONFIG_VERSION,
    POLICY_VERSION,
    ResolverConfig,
    checked_hostname,
    require_resolver,
)
from ..network.resolver import Resolver
from ..network.transport import SecureTransport
from .domain_validator import DomainValidator


def error(code: str, *, retryable: bool = False) -> ToolError:
    return ToolError(
        code=code, message=code.replace("_", " ").capitalize() + ".", retryable=retryable
    )


class PreflightError(Exception):
    def __init__(self, status: ToolStatus, code: str) -> None:
        self.status = status
        self.code = code


@dataclass(frozen=True)
class Plan:
    hostname: str
    domain: str
    t01_id: UUID
    resolver: ResolverConfig
    transport: SecureTransport

    @property
    def hosts(self) -> tuple[str, ...]:
        return web_hosts(self.hostname, self.domain)


def validated_identity(target: str, budget: Budget) -> tuple[str, str, UUID]:
    preflight = DomainValidator().execute(
        ToolRequest(
            target=target,
            timeout=budget.require_remaining(),
            policy_version=POLICY_VERSION,
            config_version=CONFIG_VERSION,
        )
    )
    budget.require_remaining()
    if preflight.status == ToolStatus.TIMEOUT:
        raise TimeoutError
    if preflight.status not in {ToolStatus.SUCCESS, ToolStatus.BLOCKED}:
        raise PreflightError(ToolStatus.FAILED, "preflight_failed")
    data = preflight.data
    if (
        preflight.status != ToolStatus.SUCCESS
        or data is None
        or not data.is_valid
        or data.hostname is None
        or data.registrable_domain is None
    ):
        raise PreflightError(ToolStatus.BLOCKED, "target_rejected")
    try:
        return (
            checked_hostname(data.hostname),
            checked_hostname(data.registrable_domain),
            (preflight.execution_id),
        )
    except ValueError:
        raise PreflightError(ToolStatus.BLOCKED, "target_policy") from None


def plan(request: WebRequest, adapter: Resolver, budget: Budget) -> Plan:
    if (request.policy_version, request.config_version) != (POLICY_VERSION, CONFIG_VERSION):
        raise PreflightError(ToolStatus.BLOCKED, "unsupported_version")
    try:
        resolver = require_resolver(request.resolver, request.allow_network)
    except ValueError:
        raise PreflightError(ToolStatus.BLOCKED, "network_opt_in_required") from None
    host, domain, t01_id = validated_identity(request.target, budget)
    return Plan(
        host,
        domain,
        t01_id,
        resolver,
        SecureTransport(
            DestinationAuthorizer(adapter, resolver, allow_network=request.allow_network)
        ),
    )


def rejected[D: BaseModel](result: ToolResult[D], exc: Exception) -> None:
    if isinstance(exc, PreflightError):
        result.status = exc.status
        result.errors = [error(exc.code)]
    elif isinstance(exc, TimeoutError):
        result.status = ToolStatus.TIMEOUT
        result.errors = [error("execution_timeout", retryable=True)]
    else:
        result.status = ToolStatus.PARTIAL if result.data else ToolStatus.FAILED
        result.errors = [error("internal_error")]


def elapsed(budget: Budget, start: float) -> int:
    return max(0, int((budget.clock() - start) * 1000))


def outcome(probes: Sequence[WebProbe], usable: bool, budget: Budget) -> ToolStatus:
    states = {probe.status for probe in probes}
    if states == {ProbeStatus.COMPLETE}:
        return ToolStatus.SUCCESS
    if usable:
        return ToolStatus.PARTIAL
    if states == {ProbeStatus.BLOCKED}:
        return ToolStatus.BLOCKED
    if not budget.remaining() or states <= {ProbeStatus.SKIPPED_BUDGET, ProbeStatus.TIMEOUT}:
        return ToolStatus.TIMEOUT
    return ToolStatus.FAILED


def counts(probes: Sequence[WebProbe]) -> dict[str, int]:
    skipped = sum(p.status == ProbeStatus.SKIPPED_BUDGET for p in probes)
    complete = sum(p.status == ProbeStatus.COMPLETE for p in probes)
    return {
        "planned_count": len(probes),
        "completed_count": complete,
        "skipped_count": skipped,
        "attempted_count": len(probes) - skipped,
        "failed_count": len(probes) - skipped - complete,
    }


def envelope[D: BaseModel](
    result_type: type[ToolResult[D]], name: str, started_at: datetime
) -> ToolResult[D]:
    # The raw user input can contain credentials and never enters a network result.
    return result_type(
        tool_name=name,
        tool_version="0.1.0",
        execution_id=uuid4(),
        target="[redacted]",
        status=ToolStatus.FAILED,
        started_at=started_at,
        duration_ms=0,
    )


def construct[M: BaseModel](model: type[M], **fields: object) -> M:
    """Retry validation of captured data once without replaying network operations."""
    try:
        return model(**fields)
    except CancelledError:
        raise
    except Exception:
        return model.model_validate(fields)


def construction_problem[D: BaseModel](
    result: ToolResult[D], code: str, *, retryable: bool = False
) -> None:
    if not any(item.code == code for item in result.errors):
        result.errors.append(error(code, retryable=retryable))
    if result.status == ToolStatus.SUCCESS:
        result.status = ToolStatus.PARTIAL


def seal_assessment[M: ToolResult[Any]](result: M, limit: int) -> M:
    """Validate the assembled envelope without repeating I/O."""
    fields = result.model_dump(mode="python")
    try:
        if len(result.model_dump_json().encode("utf-8")) + 1 <= limit:
            try:
                return construct(type(result), **fields)
            except CancelledError:
                raise
            except Exception:
                construction_problem(result, "envelope_construction_failed")
                recovered = type(result).model_validate(result.model_dump(mode="python"))
                if len(recovered.model_dump_json().encode("utf-8")) + 1 <= limit:
                    return recovered
    except CancelledError:
        raise
    except Exception:
        pass
    fields.update(
        target="[redacted]",
        data=None,
        evidence=[],
        warnings=[],
        status=ToolStatus.FAILED,
        errors=[error("assessment_output_invalid")],
    )
    return type(result).model_validate(fields)


def facts(
    plan: Plan,
    subject: str,
    source: str,
    observed: datetime,
    probe_id: UUID,
    item_id: UUID,
    peer: PeerObservation | None,
    fields: dict[str, JsonValue],
    *,
    mode: str | None = None,
    trust_store: str | None = None,
    trust_store_version: str | None = None,
    trust_store_sha256: str | None = None,
    tls_policy_version: str | None = None,
    inferred: Mapping[str, tuple[str, ...]] | None = None,
    verified: frozenset[str] = frozenset(),
) -> list[Evidence]:
    details: dict[str, JsonValue] = {
        "probe_id": str(probe_id),
        "observation_id": str(item_id),
        "attempt_id" if mode is not None else "hop_id": str(item_id),
        "t01_execution_id": str(plan.t01_id),
        "policy_version": POLICY_VERSION,
        "config_version": CONFIG_VERSION,
        "resolver_address": plan.resolver.address,
        "resolver_port": plan.resolver.port,
        "resolver_source": plan.resolver.source,
        "tls_policy_version": tls_policy_version,
        "trust_store_version": trust_store_version,
        "trust_store_sha256": trust_store_sha256,
        "resolution_id": str(peer.resolution_id) if peer else None,
        "query_ids": [str(item) for item in peer.query_ids] if peer else None,
        "peer_ip": peer.peer_ip if peer else None,
        "peer_port": peer.peer_port if peer else None,
        "mode": mode,
        "trust_store": trust_store,
    }
    inferred = inferred or {}
    observations = [
        Evidence(
            evidence_id=uuid4(),
            subject=subject,
            attribute=attribute,
            value=value,
            evidence_type=(
                EvidenceType.UNKNOWN
                if value is None
                else EvidenceType.INFERRED
                if attribute in inferred
                else EvidenceType.OBSERVED
            ),
            source=source,
            observed_at=observed.astimezone(UTC),
            verification_status=(
                VerificationStatus.VERIFIED
                if attribute in verified and value is True
                else VerificationStatus.UNVERIFIED
            ),
            details=details,
        )
        for attribute, value in fields.items()
    ]
    supporting = {
        item.attribute: item.evidence_id
        for item in observations
        if item.evidence_type == EvidenceType.OBSERVED
    }
    for item in observations:
        if item.evidence_type == EvidenceType.INFERRED:
            item.supporting_evidence_ids = [
                supporting[name] for name in inferred[item.attribute] if name in supporting
            ]
    return observations
