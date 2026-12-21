"""Operator-controlled verification of an exact, small, root-only test plan."""

import json
import os
import platform
import ssl
import stat
from collections.abc import Callable
from concurrent.futures import CancelledError
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from time import sleep
from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

from .discovery.observations import evidence_reference
from .discovery.qualification import RULES_SHA256
from .discovery.store import directory
from .models._json import strict_json
from .models.dns import (
    CAAData,
    DNSQueryResult,
    DNSRequest,
    DNSResult,
    RecordType,
    SOAData,
    TXTData,
    query_plan,
)
from .models.http import HTTPRequest, HTTPResult
from .models.signatures import SIGNATURE_SHA256
from .models.technology import TechnologyRequest
from .models.tls import TLSAttempt, TLSRequest, TLSResult
from .models.tool import ToolRequest, ToolStatus
from .models.web import web_hosts
from .network.budget import Budget
from .network.http import HEADER_LIMIT, WIRE_LIMIT
from .network.pilot import PilotStop, active
from .network.policy import (
    CONFIG_VERSION,
    POLICY_VERSION,
    ResolverConfig,
    checked_hostname,
    require_resolver,
)
from .network.transport import trust_bundle
from .tools._offline_psl import PSL_SHA256
from .tools.dns_checker import DNSChecker
from .tools.domain_validator import DomainValidator
from .tools.http_checker import HTTPChecker
from .tools.technology_detector import TechnologyDetector
from .tools.tls_checker import TLSChecker

type Identifier = Annotated[str, Field(pattern=r"^[a-zA-Z0-9._-]{1,80}$")]
type Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
type Revision = Annotated[str, Field(pattern=r"^[a-f0-9]{40}$")]


class EvidenceWriteError(CancelledError):
    """Propagate a persistence failure through the assessment tools."""


class PilotRecord(BaseModel):
    model_config = ConfigDict(frozen=True, strict=True, extra="forbid")


class PlanScope(PilotRecord):
    schema_version: Literal["1.1"]
    revision: Revision
    implementation_sha256: Digest
    purpose_ref: Identifier
    terms_ref: Identifier
    reference_ref: Identifier
    starts_at: AwareDatetime
    expires_at: AwareDatetime
    resolver: ResolverConfig
    websites: Annotated[tuple[str, ...], Field(min_length=1, max_length=5)]
    hosts: Annotated[tuple[str, ...], Field(min_length=1, max_length=5)]
    protocols: Literal["http_and_https"]
    questions: Annotated[tuple[tuple[str, RecordType], ...], Field(min_length=1, max_length=200)]
    seconds: Annotated[int, Field(ge=1, le=900)] = 900
    connections: Annotated[int, Field(ge=1, le=60)] = 60
    transactions: Annotated[int, Field(ge=1, le=200)] = 200
    application_response_bytes: Annotated[int, Field(ge=1, le=160 * 1024 * 1024)] = (
        160 * 1024 * 1024
    )

    @model_validator(mode="after")
    def scope(self) -> "PlanScope":
        require_resolver(self.resolver, True)
        if (
            self.starts_at >= self.expires_at
            or self.expires_at - self.starts_at > timedelta(days=1)
            or len(set(self.hosts)) != len(self.hosts)
            or len(set(self.websites)) != len(self.websites)
            or len(set(self.questions)) != len(self.questions)
            or not set(self.websites) <= set(self.hosts)
        ):
            raise ValueError("Invalid pilot scope or window.")
        for host in self.hosts:
            checked_hostname(host)
        for name, kind in self.questions:
            if not name.endswith(".") or (name.startswith("_dmarc.") and kind != RecordType.TXT):
                raise ValueError("Invalid pilot DNS question.")
            checked_hostname(name[:-1].removeprefix("_dmarc."))
        return self


class Plan(PlanScope):
    retention_days: Annotated[int, Field(ge=1, le=90)]


class Approval(PilotRecord):
    plan_sha256: Digest
    revision: Revision
    authorization_id: Identifier
    reviewer: Identifier


def load[M: PilotRecord](path: Path, model: type[M], *, private: bool = False) -> tuple[M, str]:
    with directory(path.parent) as parent:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open(path.name, flags, dir_fd=parent), "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > 32768:
                raise ValueError("Expected bounded pilot input file.")
            if private and (stat.S_IMODE(info.st_mode) != 0o600 or info.st_uid != os.geteuid()):
                raise ValueError("Approval file requires private ownership and mode.")
            raw = stream.read(32769)
    if len(raw) > 32768:
        raise ValueError("Pilot input exceeds its byte limit.")
    strict_json(raw, max_nodes=2000, max_string=253)
    return model.model_validate_json(raw), sha256(raw).hexdigest()


@dataclass
class Session:
    plan: PlanScope
    deadline: Budget
    now: Callable[[], datetime]
    wait: Callable[[float], None]
    record: Callable[[dict[str, object]], None]
    dns_attempts: int = 0
    connection_attempts: int = 0
    reserved_application_bytes: int = 0
    next_connection: float = 0
    next_website: float = 0
    authorization_deadline: float | None = None

    def remaining(self) -> float:
        utc = self.now()
        if not self.plan.starts_at <= utc < self.plan.expires_at:
            raise PilotStop("outside_approval_window")
        tick = self.deadline.clock()
        projected = tick + (self.plan.expires_at - utc).total_seconds()
        if self.authorization_deadline is None or projected < self.authorization_deadline:
            self.authorization_deadline = projected
        if tick >= self.authorization_deadline:
            raise PilotStop("outside_approval_window")
        remaining = min(self.deadline.deadline, self.authorization_deadline) - tick
        if remaining <= 0:
            raise PilotStop("elapsed_budget")
        return remaining

    def pace(self, earliest: float, budget: Budget) -> None:
        delay = earliest - self.deadline.clock()
        remaining = min(self.remaining(), budget.remaining())
        if remaining <= 0 or delay >= remaining:
            raise PilotStop("pacing_budget")
        if delay > 0:
            self.wait(delay)
        self.remaining()
        if self.deadline.clock() < earliest or not budget.remaining():
            raise PilotStop("pacing_budget")

    def website(self) -> None:
        self.pace(self.next_website, self.deadline)
        self.next_website = self.deadline.clock() + 1

    def destination(self, host: str, scheme: str) -> None:
        self.remaining()
        if host not in self.plan.hosts or scheme not in {"http", "https"}:
            raise PilotStop("destination_outside_scope")
        if self.connection_attempts >= self.plan.connections:
            raise PilotStop("connection_budget")
        self.pace(self.next_connection, self.deadline)

    def reserve_response(self, count: int) -> None:
        if self.reserved_application_bytes + count > self.plan.application_response_bytes:
            raise PilotStop("response_byte_budget")
        self.reserved_application_bytes += count

    def dns(
        self, name: str, kind: str, resolver: ResolverConfig, budget: Budget, tcp: bool
    ) -> None:
        self.remaining()
        budget.require_remaining()
        if resolver != self.plan.resolver or (name, kind) not in self.plan.questions:
            raise PilotStop("dns_outside_scope")
        if self.dns_attempts >= self.plan.transactions:
            raise PilotStop("dns_budget")
        self.reserve_response(65537)
        self.dns_attempts += 1
        self.record({"dns": name, "type": kind, "tcp": tcp, "attempt": self.dns_attempts})

    def dns_observation(self, query: DNSQueryResult) -> None:
        self.record(_dns_facts(query))

    def alias(self, name: str, kind: str) -> None:
        if (name, kind) not in self.plan.questions:
            raise PilotStop("alias_outside_scope")

    def connect(self, address: str, port: int, budget: Budget) -> None:
        self.pace(self.next_connection, budget)
        if self.connection_attempts >= self.plan.connections:
            raise PilotStop("connection_budget")
        self.connection_attempts += 1
        self.next_connection = self.deadline.clock() + 2
        self.record({"ip": address, "port": port, "attempt": self.connection_attempts})

    def http(self, scheme: str, host: str, path: bytes) -> None:
        if path != b"/":
            raise PilotStop("http_path_outside_scope")
        self.destination(host, scheme)
        self.reserve_response(HEADER_LIMIT + WIRE_LIMIT)

    def status(self, status: int) -> None:
        if status in {401, 403, 429, 451}:
            self.record({"access_status": status})
            raise PilotStop("access_restricted")


def implementation_sha256() -> str:
    """Hash the installed package source and runtime data in a portable order."""
    root = Path(__file__).parent
    digest = sha256()
    for path in sorted(root.rglob("*")):
        if path.suffix in {".py", ".json", ".LICENSE", ".typed"} and path.is_file():
            digest.update(path.relative_to(root).as_posix().encode() + b"\0")
            digest.update(sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def validate_identities(plan: PlanScope) -> list[dict[str, str]]:
    observations: list[dict[str, str]] = []
    for host in plan.hosts:
        result = DomainValidator().execute(
            ToolRequest(
                target=host,
                timeout=5.0,
                policy_version=POLICY_VERSION,
                config_version=CONFIG_VERSION,
            )
        )
        if (
            result.status != ToolStatus.SUCCESS
            or result.data is None
            or result.data.hostname != host
            or not result.data.registrable_domain
        ):
            raise ValueError("Pilot hostname failed canonical validation.")
        domain = result.data.registrable_domain
        needed = {(host + ".", kind) for kind in (RecordType.A, RecordType.AAAA)}
        if host in plan.websites:
            if not set(web_hosts(host, domain)) <= set(plan.hosts):
                raise ValueError("Include each automatically selected web hostname in the plan.")
            needed.update(query_plan(host, domain))
        if not needed <= set(plan.questions):
            raise ValueError("Include every planned DNS question in the exact approved scope.")
        observations.append({"host": host, "domain": domain})
    return observations


def execute(plan_path: Path, approval_path: Path, output: Path) -> str:
    """Load exact approved bytes and run within the approved scope."""
    plan, plan_hash = load(plan_path, Plan)
    approval, _ = load(approval_path, Approval, private=True)
    if (
        approval.plan_sha256 != plan_hash
        or approval.revision != plan.revision
        or plan.implementation_sha256 != implementation_sha256()
    ):
        raise ValueError("Approval does not match the plan and revision.")

    def now() -> datetime:
        return datetime.now(UTC)

    identities = validate_identities(plan)
    start = now()
    if not plan.starts_at <= start < plan.expires_at:
        raise ValueError("Execution is outside the approved window.")
    deadline = Budget.start(min(plan.seconds, (plan.expires_at - start).total_seconds()))
    with directory(output) as parent:
        info = os.fstat(parent)
        if stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != os.geteuid():
            raise OSError("Pilot output directory must be private.")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        with os.fdopen(os.open("pilot.jsonl", flags, 0o600, dir_fd=parent), "w") as stream:
            journal_bytes = 0

            def record(event: dict[str, object]) -> None:
                nonlocal journal_bytes
                try:
                    line = json.dumps({"utc": now().isoformat(), **event}, allow_nan=False)
                    journal_bytes += len(line.encode("utf-8")) + 1
                    if journal_bytes > 32 * 1024 * 1024:
                        raise EvidenceWriteError("Pilot evidence limit reached.")
                    stream.write(line + "\n")
                    stream.flush()
                    os.fsync(stream.fileno())
                except OSError as exc:
                    raise EvidenceWriteError from exc

            session = Session(
                plan,
                deadline,
                now,
                sleep,
                record,
            )
            record(
                {
                    "plan_sha256": plan_hash,
                    "revision": plan.revision,
                    "implementation_sha256": plan.implementation_sha256,
                    "approval": approval.authorization_id,
                    "resolver": plan.resolver.model_dump(mode="json"),
                    "application_response_reservation_limit": plan.application_response_bytes,
                    "policy": POLICY_VERSION,
                    "psl": PSL_SHA256,
                    "signatures": SIGNATURE_SHA256,
                    "rules": RULES_SHA256,
                    "trust": trust_bundle()[2],
                    "os": platform.platform(),
                    "python": platform.python_version(),
                    "openssl": ssl.OPENSSL_VERSION,
                    "identities": identities,
                }
            )
            token = active.set(session)
            reason = "completed"
            try:
                session.record(
                    {
                        "tool": "T05",
                        "status": "not_dispatched",
                        "reason": "live_registry_prohibited",
                    }
                )
                for host in plan.websites:
                    session.website()
                    _observe(session, host)
                    session.remaining()
            except PilotStop as stop:
                reason = str(stop)
            except EvidenceWriteError:
                reason = "persistence_failed"
                raise OSError("Pilot evidence persistence failed.") from None
            except (CancelledError, KeyboardInterrupt):
                reason = "cancelled"
                raise
            except Exception:
                reason = "execution_failed"
                raise
            finally:
                active.reset(token)
                if reason != "persistence_failed":
                    record(
                        {
                            "stop": reason,
                            "dns": session.dns_attempts,
                            "connections": session.connection_attempts,
                            "reserved_application_bytes": session.reserved_application_bytes,
                        }
                    )
    return reason


def _dns_facts(query: DNSQueryResult) -> dict[str, object]:
    records: list[dict[str, object]] = []
    for record in query.records:
        payload = record.payload
        value: dict[str, object] | None = payload.model_dump(mode="json")
        withheld = []
        if isinstance(payload, (TXTData, CAAData)):
            value = None
            withheld.append("value")
        elif isinstance(payload, SOAData) and value is not None:
            del value["rname"]
            withheld.append("rname")
        records.append(
            {
                "owner": record.owner,
                "type": record.rrtype.value,
                "ttl": record.ttl,
                "value": value,
                "unknown_for_comparison": withheld,
            }
        )
    return {
        "dns_observation": str(query.query_id),
        "name": query.qname,
        "type": query.qtype.value,
        "status": query.status.value,
        "rcode": query.rcode,
        "resolver": query.resolver.model_dump(mode="json"),
        "aliases": query.cname_chain,
        "negative_ttl": query.negative_ttl,
        "records": records,
    }


def _tls_facts(attempt: TLSAttempt) -> dict[str, object]:
    certificate = attempt.certificate
    return {
        "mode": attempt.mode,
        "attempt_id": str(attempt.attempt_id),
        "verified": attempt.verification_passed,
        "hostname_valid": attempt.hostname_valid,
        "chain_valid": attempt.chain_valid,
        "verify_reason": attempt.verify_reason,
        "certificate_sha256": certificate.sha256 if certificate else None,
        "certificate_expiry": certificate.not_after.isoformat()
        if certificate is not None and certificate.not_after is not None
        else None,
        "peer": attempt.peer.model_dump(mode="json") if attempt.peer else None,
        "error": attempt.error.code if attempt.error else None,
    }


def _observe(session: Session, host: str) -> None:
    resolver = session.plan.resolver

    def timeout() -> float:
        return min(60.0, session.remaining())

    dns = DNSChecker().execute(
        DNSRequest(target=host, resolver=resolver, allow_network=True, timeout=timeout())
    )
    session.record(
        {
            "host": host,
            "tool": "T02",
            "status": dns.status.value,
            "execution_id": str(dns.execution_id),
            "queries": [str(query.query_id) for query in dns.data.queries]
            if isinstance(dns.data, DNSResult)
            else [],
        }
    )
    http = HTTPChecker().execute(
        HTTPRequest(target=host, resolver=resolver, allow_network=True, timeout=timeout())
    )
    if isinstance(http.data, HTTPResult):
        session.record(
            {
                "host": host,
                "tool": "T03",
                "execution_id": str(http.execution_id),
                "artifacts": [
                    {
                        "artifact_id": str(item.artifact_id),
                        "sha256": item.sha256,
                        "probe_id": str(item.probe_id),
                        "hop_id": str(item.hop_id),
                        "origin": item.final_origin,
                        "truncated": item.truncated,
                    }
                    for item in http.data.artifacts
                ],
                "status": http.status.value,
                "probes": [
                    {
                        "origin": probe.initial_origin,
                        "status": probe.status.value,
                        "redirect": probe.redirect_outcome,
                        "hops": [
                            {
                                "status": hop.status_code,
                                "hop_id": str(hop.hop_id),
                                "origin": hop.origin,
                                "redirect_target": hop.redirect_target,
                                "peer": hop.peer.model_dump(mode="json") if hop.peer else None,
                            }
                            for hop in probe.hops
                        ],
                    }
                    for probe in http.data.probes
                ],
            }
        )
    else:
        session.record({"host": host, "tool": "T03", "status": http.status.value})
    tls = TLSChecker().execute(
        TLSRequest(target=host, resolver=resolver, allow_network=True, timeout=timeout())
    )
    session.record(
        {
            "host": host,
            "tool": "T04",
            "execution_id": str(tls.execution_id),
            "status": tls.status.value,
            "probes": [
                {
                    "host": probe.hostname,
                    "status": probe.status.value,
                    "attempts": [
                        _tls_facts(attempt)
                        for attempt in (probe.verified_attempt, probe.diagnostic_attempt)
                        if attempt is not None
                    ],
                }
                for probe in tls.data.probes
            ]
            if isinstance(tls.data, TLSResult)
            else [],
        }
    )
    if isinstance(http.data, HTTPResult) and http.data.artifacts:
        technology = TechnologyDetector().execute(TechnologyRequest(source=http, timeout=timeout()))
        session.record(
            {
                "host": host,
                "tool": "T06",
                "execution_id": str(technology.execution_id),
                "source_execution_id": str(http.execution_id),
                "artifact_assessments": [
                    item.model_dump(mode="json") for item in technology.data.artifacts
                ]
                if technology.data
                else [],
                "evidence": [
                    {
                        **evidence_reference(technology.execution_id, item).model_dump(mode="json"),
                        "attribute": item.attribute,
                        "subject": item.subject,
                        "support": [str(ref) for ref in item.supporting_evidence_ids],
                        "signature_id": item.details.get("signature_id"),
                        "tag_ordinal": item.details.get("tag_ordinal"),
                    }
                    for item in technology.evidence
                ],
                "status": technology.status.value,
                "state": technology.data.detection_state if technology.data else None,
                "findings": [
                    {
                        "technology_id": finding.technology_id,
                        "origin": finding.origin,
                        "confidence": finding.confidence,
                        "evidence_id": str(finding.evidence_id),
                        "versions": finding.versions,
                    }
                    for finding in technology.data.findings
                ]
                if technology.data
                else [],
            }
        )
    else:
        session.record(
            {
                "host": host,
                "tool": "T06",
                "status": "not_dispatched",
                "reason": "capture_unavailable",
                "comparison": "unknown",
            }
        )
