from datetime import timedelta
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import Field, JsonValue, model_validator

from ..network.policy import CONFIG_VERSION, POLICY_VERSION, ResolverConfig
from ._assessment import AssessmentEnvelope
from .common import UtcDatetime
from .evidence import EvidenceType, VerificationStatus
from .http import SHA256, StatusCode
from .tool import ToolError, ToolStatus
from .web import (
    TLS_POLICY,
    PeerObservation,
    WebHostname,
    WebModel,
    WebOrigin,
    WebRequest,
    distinct_proofs,
)

MAX_REGISTRATION_OUTPUT = 512 * 1024
REGISTRY_MANIFEST_SHA256 = "04ebcf44333bb602b5d5630dfaa94aefeec54898e2a4e94942da410eeecabea4"
REGISTRY_ORIGIN = "https://rdap.dns.pl"
type LookupOutcome = Literal[
    "found",
    "not_found",
    "rate_limited",
    "access_denied",
    "unsupported",
    "inconclusive",
    "invalid_response",
    "transport_error",
    "timeout",
    "blocked",
]
type Action = Literal["registration", "last changed", "expiration"]
ACTIONS: tuple[Action, ...] = ("registration", "last changed", "expiration")


class RegistrationRequest(WebRequest):
    timeout: Annotated[float, Field(strict=True, gt=0, le=120)] = 30.0


class RegistryHop(WebModel):
    hop_id: UUID
    origin: WebOrigin
    observed_at: UtcDatetime
    status_code: StatusCode | None = None
    peer: PeerObservation | None = None
    tls_verified: bool | None = None
    tls_policy_version: Literal["1.0"] = TLS_POLICY
    trust_store_version: Annotated[str, Field(min_length=1, max_length=80)] | None = None
    trust_store_sha256: SHA256 | None = None
    redirect: Literal["followed", "denied", "loop", "limit"] | None = None

    @model_validator(mode="after")
    def check_transport(self) -> Self:
        if (
            not self.origin.startswith("https://")
            or (self.peer and self.peer.peer_port not in {None, 443})
            or (
                self.peer is not None
                and self.peer.expires_at - self.peer.queried_at > timedelta(seconds=60)
            )
            or (
                self.tls_verified is not None
                and (
                    self.peer is None
                    or self.peer.peer_port != 443
                    or self.trust_store_version is None
                )
            )
            or ((self.trust_store_version is None) != (self.trust_store_sha256 is None))
            or (
                self.status_code is not None
                and (
                    self.peer is None
                    or self.peer.peer_port != 443
                    or self.tls_verified is not True
                    or self.trust_store_version is None
                )
            )
            or (self.redirect is not None and self.status_code not in {301, 302, 303, 307, 308})
        ):
            raise ValueError("Registry hop provenance does not reconcile.")
        return self


class RegistrationEvent(WebModel):
    action: Action
    date: UtcDatetime
    source: WebOrigin


class RegistrationResult(WebModel):
    hostname: WebHostname
    registrable_domain: WebHostname
    t01_execution_id: UUID
    resolver: ResolverConfig
    policy_version: str = POLICY_VERSION
    config_version: str = CONFIG_VERSION
    registry_id: Literal["nask-pl"] | None = None
    manifest_version: Literal["1.0"]
    manifest_sha256: SHA256
    source_origin: WebOrigin | None = None
    hops: tuple[RegistryHop, ...] = Field(default=(), max_length=4)
    observed_at: UtcDatetime | None = None
    http_status: StatusCode | None = None
    outcome: LookupOutcome
    object_existence: Literal["present", "not_found", "unknown"] = "unknown"
    registration_state: Literal[
        "registered", "reserved", "expired", "blocked", "delete blocked", "book blocked", "unknown"
    ] = "unknown"
    registrar: Annotated[str, Field(min_length=1, max_length=256)] | None = None
    statuses: tuple[Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9 -]{0,63}$")], ...] | None = (
        Field(default=None, max_length=64)
    )
    nameservers: tuple[WebHostname, ...] | None = Field(default=None, max_length=64)
    events: tuple[RegistrationEvent, ...] | None = Field(default=None, max_length=128)
    event_coverage: Literal["missing", "empty", "complete", "partial"] = "missing"
    registered_at: UtcDatetime | None = None
    last_changed_at: UtcDatetime | None = None
    expires_at: UtcDatetime | None = None
    expiry_state: Literal["future", "elapsed", "unknown"] = "unknown"
    seconds_until_expiry: int | None = None
    days_until_expiry: int | None = None
    conflicts: tuple[Action, ...] = Field(default=(), max_length=3)
    omissions: tuple[Literal["registrar", "status", "nameservers", "events"], ...] = Field(
        default=(), max_length=4
    )
    retry_after_seconds: int | None = Field(default=None, ge=0, le=86400)
    error: ToolError | None = None

    @model_validator(mode="after")
    def reconcile(self) -> Self:
        distinct_proofs(hop.peer for hop in self.hops if hop.peer is not None)
        last = self.hops[-1] if self.hops else None
        state = {"found": "present", "not_found": "not_found"}.get(self.outcome, "unknown")
        if (
            self.hostname != self.registrable_domain
            and not self.hostname.endswith("." + self.registrable_domain)
        ) or (
            (self.policy_version, self.config_version) != (POLICY_VERSION, CONFIG_VERSION)
            or self.manifest_sha256 != REGISTRY_MANIFEST_SHA256
            or self.source_origin != (REGISTRY_ORIGIN if self.registry_id else None)
            or any(hop.origin != REGISTRY_ORIGIN for hop in self.hops)
            or (self.registry_id is None) != (self.outcome == "unsupported")
            or (self.registry_id is not None and not self.registrable_domain.endswith(".pl"))
            or len({hop.hop_id for hop in self.hops}) != len(self.hops)
            or any(hop.redirect != "followed" for hop in self.hops[:-1])
            or (self.hops and self.hops[0].origin != self.source_origin)
            or (self.http_status, self.observed_at)
            != ((last.status_code, last.observed_at) if last else (None, None))
            or (self.outcome == "found" and self.http_status != 200)
            or (self.outcome == "not_found" and self.http_status != 404)
            or (self.outcome == "access_denied" and self.http_status not in {401, 403})
            or (self.outcome not in {"found", "not_found"} and self.error is None)
            or self.object_existence != state
            or (self.retry_after_seconds is not None and self.outcome != "rate_limited")
            or (
                state != "present"
                and (
                    self.event_coverage != "missing"
                    or self.registration_state != "unknown"
                    or any(
                        item is not None
                        for item in (
                            self.registrar,
                            self.statuses,
                            self.nameservers,
                        )
                    )
                )
            )
            or (self.event_coverage == "missing") != (self.events is None)
            or (self.event_coverage == "partial") != ("events" in self.omissions)
            or (self.event_coverage == "empty" and self.events != ())
            or any(last is None or event.source != last.origin for event in (self.events or ()))
        ):
            raise ValueError("Registration observation does not reconcile.")
        conflicts: list[Action] = []
        for action, value in zip(
            ACTIONS, (self.registered_at, self.last_changed_at, self.expires_at), strict=True
        ):
            dates = {event.date for event in (self.events or ()) if event.action == action}
            if len(dates) > 1:
                conflicts.append(action)
            if value != (
                next(iter(dates)) if len(dates) == 1 and "events" not in self.omissions else None
            ):
                raise ValueError("Registry event summary does not reconcile.")
        seconds = days = None
        expiry = "unknown"
        if self.expires_at is not None and self.observed_at is not None:
            delta = self.expires_at - self.observed_at
            seconds = delta.days * 86400 + delta.seconds
            days = delta.days
            expiry = "future" if self.expires_at > self.observed_at else "elapsed"
        if self.conflicts != tuple(conflicts) or (
            self.expiry_state,
            self.seconds_until_expiry,
            self.days_until_expiry,
        ) != (expiry, seconds, days):
            raise ValueError("Registry expiry observation does not reconcile.")
        return self


def hop_details(data: RegistrationResult, hop: RegistryHop) -> dict[str, JsonValue]:
    return {
        "hop_id": str(hop.hop_id),
        "manifest_version": data.manifest_version,
        "manifest_sha256": data.manifest_sha256,
        "t01_execution_id": str(data.t01_execution_id),
        "policy_version": data.policy_version,
        "config_version": data.config_version,
        "tls_policy_version": hop.tls_policy_version,
        "resolution_id": str(hop.peer.resolution_id) if hop.peer else None,
        "query_ids": [str(item) for item in hop.peer.query_ids] if hop.peer else None,
        "peer_ip": hop.peer.peer_ip if hop.peer else None,
        "peer_port": hop.peer.peer_port if hop.peer else None,
        "trust_store_version": hop.trust_store_version,
        "trust_store_sha256": hop.trust_store_sha256,
    }


def transport_facts(hop: RegistryHop) -> dict[str, JsonValue]:
    return {
        "tls_verified": hop.tls_verified,
        "http_status": hop.status_code,
        "redirect": hop.redirect,
    }


def reported_facts(data: RegistrationResult) -> dict[str, JsonValue]:
    return {
        "registration_state": None
        if data.registration_state == "unknown"
        else data.registration_state,
        "object_existence": None if data.object_existence == "unknown" else data.object_existence,
        "registrar": data.registrar,
        "statuses": list(data.statuses) if data.statuses is not None else None,
        "nameservers": list(data.nameservers) if data.nameservers is not None else None,
        "events": [event.model_dump(mode="json") for event in data.events]
        if data.events is not None
        else None,
        "expires_at": data.expires_at.isoformat() if data.expires_at is not None else None,
    }


def expiry_facts(data: RegistrationResult) -> dict[str, JsonValue]:
    if data.expires_at is None:
        return {}
    return {
        "expiry_state": data.expiry_state,
        "seconds_until_expiry": data.seconds_until_expiry,
        "days_until_expiry": data.days_until_expiry,
    }


class RegistrationToolResult(AssessmentEnvelope[RegistrationResult]):
    output_limit = MAX_REGISTRATION_OUTPUT
    tool_name: Literal["T05"] = "T05"
    tool_version: Literal["0.1.0"] = "0.1.0"

    @model_validator(mode="after")
    def verify_evidence(self) -> Self:
        data = self.data
        if data is None:
            return self
        if (
            self.target != data.hostname
            or (self.status == ToolStatus.SUCCESS and data.outcome not in {"found", "not_found"})
            or (data.error is not None and data.error not in self.errors)
        ):
            raise ValueError("Registration envelope does not match the lookup.")
        hops = {str(hop.hop_id): hop for hop in data.hops}
        last = data.hops[-1] if data.hops else None
        index = self.evidence_index()
        seen: set[tuple[UUID, str]] = set()
        for item in self.evidence:
            hop_id = item.details.get("hop_id")
            hop = hops.get(hop_id) if isinstance(hop_id, str) else None
            if hop is None or (
                item.subject != data.registrable_domain
                or item.observed_at != hop.observed_at
                or item.details != hop_details(data, hop)
                or (hop.hop_id, item.attribute) in seen
            ):
                raise ValueError("Invalid registry evidence provenance.")
            seen.add((hop.hop_id, item.attribute))
            attribute = item.attribute
            transport = transport_facts(hop)
            reported = reported_facts(data)
            inferred = expiry_facts(data)
            verification = VerificationStatus.UNVERIFIED
            source = hop.origin
            if attribute in transport and transport[attribute] is not None:
                value = transport[attribute]
                kind = EvidenceType.OBSERVED
                if attribute == "tls_verified" and value is True:
                    verification = VerificationStatus.VERIFIED
            elif hop == last and attribute in reported:
                value = reported[attribute]
                kind = EvidenceType.UNKNOWN if value is None else EvidenceType.REPORTED
                if attribute == "events" and data.conflicts:
                    verification = VerificationStatus.CONFLICTING
            elif hop == last and attribute in inferred:
                value = inferred[attribute]
                kind = EvidenceType.INFERRED
                source = "T05"
                supports = [index[identifier] for identifier in item.supporting_evidence_ids]
                if (
                    len(supports) != 2
                    or {support.attribute for support in supports} != {"expires_at", "http_status"}
                    or any(support.details != item.details for support in supports)
                ):
                    raise ValueError("Registry expiry computation lacks its input observations.")
            else:
                raise ValueError("Unexpected registry evidence.")
            if (
                item.evidence_type != kind
                or item.verification_status != verification
                or item.source != source
                or type(item.value) is not type(value)
                or item.value != value
            ):
                raise ValueError("Registry evidence does not match its observation.")
        if self.status == ToolStatus.SUCCESS and last is not None:
            expected = {
                (hop.hop_id, key)
                for hop in data.hops
                for key, value in transport_facts(hop).items()
                if value is not None
            } | {(last.hop_id, key) for key in reported_facts(data) | expiry_facts(data)}
            if seen != expected:
                raise ValueError("Complete registry observation lacks evidence.")
        return self
