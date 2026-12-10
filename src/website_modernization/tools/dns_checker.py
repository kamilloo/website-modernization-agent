"""T02 recursive DNS inventory."""

from collections.abc import Callable
from datetime import UTC, datetime
from time import monotonic
from uuid import uuid4

from pydantic import JsonValue

from ..models.dns import (
    COMPLETED,
    AddressData,
    DNSQueryResult,
    DNSRequest,
    DNSResult,
    QueryStatus,
    query_plan,
    record_json_size,
)
from ..models.domain import ValidatedDomain
from ..models.evidence import Evidence, EvidenceType, VerificationStatus
from ..models.tool import ToolError, ToolRequest, ToolResult, ToolStatus
from ..network.budget import Budget
from ..network.policy import (
    CONFIG_VERSION,
    MAX_RECORD_JSON,
    MAX_RECORDS,
    POLICY_VERSION,
    QUERY_TIMEOUT,
    ResolverConfig,
    checked_hostname,
    require_resolver,
)
from ..network.resolver import DnspythonResolver, Question, Resolver
from . import domain_validator as t01
from .base import Tool


def _query_evidence(result: DNSQueryResult) -> list[Evidence]:
    if result.queried_at is None:
        return []
    details: dict[str, JsonValue] = {
        "query_id": str(result.query_id),
        "qtype": result.qtype.value,
        "resolver": result.resolver.address,
        "port": result.resolver.port,
        "terminal_name": result.terminal_name,
    }

    def fact(attribute: str, value: JsonValue, kind: EvidenceType) -> Evidence:
        return Evidence(
            evidence_id=uuid4(),
            subject=result.qname,
            attribute=attribute,
            value=value,
            evidence_type=kind,
            source=result.resolver.source,
            observed_at=result.queried_at,
            verification_status=VerificationStatus.UNVERIFIED,
            details=details,
        )

    records: JsonValue = (
        list(range(len(result.records))) if result.records or result.status in COMPLETED else None
    )
    evidence = [
        fact("dns.query_status", result.status.value, EvidenceType.OBSERVED),
        fact(
            "dns.rcode",
            result.rcode,
            EvidenceType.UNKNOWN if result.rcode is None else EvidenceType.OBSERVED,
        ),
        fact(
            "dns.records",
            records,
            EvidenceType.UNKNOWN if records is None else EvidenceType.OBSERVED,
        ),
    ]
    address_policy: dict[str, JsonValue] = {
        str(index): record.payload.disposition
        for index, record in enumerate(result.records)
        if isinstance(record.payload, AddressData)
    }
    if address_policy:
        disposition = fact("dns.address_policy", address_policy, EvidenceType.INFERRED)
        disposition.supporting_evidence_ids.append(evidence[-1].evidence_id)
        evidence.append(disposition)
    return evidence


class DNSChecker:
    def __init__(
        self,
        adapter: Resolver | None = None,
        *,
        preflight: Tool[ToolRequest, ToolResult[ValidatedDomain]] | None = None,
        clock: Callable[[], float] = monotonic,
    ) -> None:
        self._adapter = adapter if adapter is not None else DnspythonResolver()
        self._preflight = preflight if preflight is not None else t01.DomainValidator()
        self._clock = clock

    def execute(self, request: DNSRequest) -> ToolResult[DNSResult]:
        started_at = datetime.now(UTC)
        start = self._clock()
        budget = Budget(start + request.timeout, self._clock)
        result = ToolResult[DNSResult](
            tool_name="T02",
            tool_version="0.1.0",
            execution_id=uuid4(),
            target=t01.REDACTED,
            status=ToolStatus.FAILED,
            started_at=started_at,
            duration_ms=0,
        )
        self._execute(request, budget, result)
        result.duration_ms = int((self._clock() - start) * 1000)
        return result

    def _execute(self, request: DNSRequest, budget: Budget, result: ToolResult[DNSResult]) -> None:
        def stop(status: ToolStatus, code: str, message: str, *, retryable: bool = False) -> None:
            result.status = status
            result.errors.append(ToolError(code=code, message=message, retryable=retryable))

        if (request.policy_version, request.config_version) != (POLICY_VERSION, CONFIG_VERSION):
            stop(ToolStatus.FAILED, "unsupported_version", "Unsupported DNS policy or version.")
            return
        try:
            resolver = require_resolver(request.resolver, request.allow_network)
        except ValueError:
            stop(
                ToolStatus.BLOCKED,
                "resolver_policy",
                "An approved resolver and opt-in are required.",
            )
            return
        preflight_remaining = budget.remaining()
        if not preflight_remaining:
            stop(
                ToolStatus.TIMEOUT, "preflight_timeout", "DNS preflight timed out.", retryable=True
            )
            return
        preflight = self._preflight.execute(
            ToolRequest(
                target=request.target,
                timeout=preflight_remaining,
                policy_version=t01.POLICY_VERSION,
                config_version=t01.CONFIG_VERSION,
            )
        )
        if preflight.status == ToolStatus.TIMEOUT or not budget.remaining():
            stop(
                ToolStatus.TIMEOUT, "preflight_timeout", "DNS preflight timed out.", retryable=True
            )
            return
        if preflight.status not in {ToolStatus.SUCCESS, ToolStatus.BLOCKED}:
            stop(ToolStatus.FAILED, "preflight_failed", "Domain preflight failed.")
            return
        identity = preflight.data
        if (
            preflight.status == ToolStatus.BLOCKED
            or identity is None
            or not identity.is_valid
            or identity.hostname is None
            or identity.registrable_domain is None
        ):
            stop(ToolStatus.BLOCKED, "target_rejected", "Domain preflight rejected the target.")
            return
        try:
            hostname = checked_hostname(identity.hostname)
            domain = checked_hostname(identity.registrable_domain)
        except ValueError:
            stop(ToolStatus.BLOCKED, "target_policy", "DNS policy rejected the normalized name.")
            return
        result.target = hostname
        queries = self._run_plan(hostname, domain, resolver, budget)
        attempted = sum(item.queried_at is not None for item in queries)
        completed = sum(item.status in COMPLETED for item in queries)
        complete = completed == len(queries)
        result.data = DNSResult(
            hostname=hostname,
            registrable_domain=domain,
            t01_execution_id=preflight.execution_id,
            resolver=resolver,
            planned_count=len(queries),
            attempted_count=attempted,
            completed_count=completed,
            failed_count=attempted - completed,
            skipped_count=len(queries) - attempted,
            inventory_complete=complete,
            queries=queries,
        )
        result.evidence.extend(evidence for item in queries for evidence in _query_evidence(item))
        result.evidence.append(
            Evidence(
                evidence_id=uuid4(),
                subject=hostname,
                attribute="dns.inventory_complete",
                value=complete,
                evidence_type=EvidenceType.INFERRED,
                source="T02",
                observed_at=datetime.now(UTC),
                verification_status=VerificationStatus.UNVERIFIED,
                supporting_evidence_ids=[
                    evidence.evidence_id
                    for evidence in result.evidence
                    if evidence.attribute == "dns.query_status"
                ],
                details={
                    "planned": len(queries),
                    "attempted": attempted,
                    "completed": completed,
                    "failed": attempted - completed,
                    "skipped": len(queries) - attempted,
                    "t01_execution_id": str(preflight.execution_id),
                    "policy_version": POLICY_VERSION,
                    "config_version": CONFIG_VERSION,
                },
            )
        )
        if any(item.truncated for item in queries):
            result.warnings.append("DNS record inventory was limited.")
        if complete:
            result.status = ToolStatus.SUCCESS
        elif completed:
            result.warnings.append("DNS inventory is incomplete.")
            result.status = ToolStatus.PARTIAL
        elif not budget.remaining() or all(
            item.status in {QueryStatus.TIMEOUT, QueryStatus.SKIPPED} for item in queries
        ):
            stop(
                ToolStatus.TIMEOUT,
                "dns_timeout",
                "No DNS queries completed before timeout.",
                retryable=True,
            )
        else:
            stop(
                ToolStatus.FAILED,
                "dns_failed",
                "No DNS queries completed.",
                retryable=any(item.error and item.error.retryable for item in queries),
            )

    def _run_plan(
        self, hostname: str, domain: str, resolver: ResolverConfig, budget: Budget
    ) -> tuple[DNSQueryResult, ...]:
        queries: list[DNSQueryResult] = []
        record_count = record_bytes = 0
        for name, rrtype in query_plan(hostname, domain):
            question = Question(uuid4(), name, rrtype)
            query_budget = budget.limit(QUERY_TIMEOUT)
            if not query_budget.remaining():
                queries.append(question.outcome(resolver, QueryStatus.SKIPPED, None, 0))
                continue

            began = budget.clock()
            queried_at = datetime.now(UTC)
            try:
                observation = self._adapter.query(
                    question, resolver, query_budget, allow_network=True
                )
                if (
                    observation.query_id,
                    observation.qname,
                    observation.qtype,
                    observation.resolver,
                ) != (question.query_id, name, rrtype, resolver) or observation.queried_at is None:
                    raise ValueError("Adapter response does not match the query.")
                if not query_budget.remaining() and observation.status != QueryStatus.TIMEOUT:
                    observation = question.outcome(
                        resolver,
                        QueryStatus.TIMEOUT,
                        queried_at,
                        int((budget.clock() - began) * 1000),
                        rcode=observation.rcode,
                    )
            except TimeoutError:
                observation = question.outcome(
                    resolver, QueryStatus.TIMEOUT, queried_at, int((budget.clock() - began) * 1000)
                )
            except (OSError, ValueError) as error:
                status = (
                    QueryStatus.MALFORMED
                    if isinstance(error, ValueError)
                    else QueryStatus.TRANSPORT_ERROR
                )
                observation = question.outcome(
                    resolver, status, queried_at, int((budget.clock() - began) * 1000)
                )
            added_bytes = sum(record_json_size(record) for record in observation.records)
            if (
                record_count + len(observation.records) > MAX_RECORDS
                or record_bytes + added_bytes > MAX_RECORD_JSON
            ):
                observation = question.outcome(
                    resolver,
                    QueryStatus.LIMIT,
                    observation.queried_at,
                    observation.duration_ms,
                    rcode=observation.rcode,
                )
            else:
                record_count += len(observation.records)
                record_bytes += added_bytes
            queries.append(observation)
        return tuple(queries)
