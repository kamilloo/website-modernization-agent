from __future__ import annotations

from collections.abc import Iterable
from enum import StrEnum
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StrictBool, model_validator

from ..network.policy import (
    CONFIG_VERSION,
    POLICY_VERSION,
    NumericIP,
    ResolverConfig,
    TimeoutSeconds,
    address_disposition,
    checked_hostname,
    require_resolver,
)
from .common import UtcDatetime
from .domain import WebScheme
from .tool import ToolError, ToolRequest


def _origin(value: str) -> str:
    scheme, separator, host = value.partition("://")
    if not separator or scheme not in {"http", "https"}:
        raise ValueError("Expected a canonical HTTP origin.")
    checked_hostname(host)
    return value


type WebOrigin = Annotated[str, AfterValidator(_origin)]
type WebHostname = Annotated[str, AfterValidator(checked_hostname)]


WEB_SCHEMES: tuple[WebScheme, WebScheme] = ("http", "https")
TLS_POLICY: Literal["1.0"] = "1.0"


def web_hosts(hostname: str, domain: str) -> tuple[str, ...]:
    if hostname != domain and not hostname.endswith("." + domain):
        raise ValueError("Hostname must belong to its registrable domain.")
    if hostname in {domain, "www." + domain}:
        return domain, "www." + domain
    return (hostname,)


def distinct_proofs(peers: Iterable[PeerObservation]) -> None:
    seen: set[UUID] = set()
    for peer in peers:
        identifiers = {peer.resolution_id, *peer.query_ids}
        if len(identifiers) != 3 or seen & identifiers:
            raise ValueError("Connection provenance must be distinct.")
        seen.update(identifiers)


class WebRequest(ToolRequest):
    resolver: ResolverConfig | None = None
    allow_network: StrictBool = False
    timeout: TimeoutSeconds
    policy_version: str = POLICY_VERSION
    config_version: str = CONFIG_VERSION


class ProbeStatus(StrEnum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    BLOCKED = "blocked"
    TIMEOUT = "timeout"
    TRANSPORT_ERROR = "transport_error"
    TLS_VERIFICATION_FAILED = "tls_verification_failed"
    PROTOCOL_ERROR = "protocol_error"
    INVALID_RESPONSE = "invalid_response"
    LIMIT_EXCEEDED = "limit_exceeded"
    SKIPPED_BUDGET = "skipped_budget"


class WebModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class PeerObservation(WebModel):
    resolution_id: UUID
    query_ids: tuple[UUID, UUID]
    queried_at: UtcDatetime
    expires_at: UtcDatetime
    selected_ip: NumericIP
    peer_ip: NumericIP | None = None
    peer_port: int | None = Field(default=None, ge=1, le=65535)

    @model_validator(mode="after")
    def consistent_peer(self) -> Self:
        if self.expires_at <= self.queried_at or self.query_ids[0] == self.query_ids[1]:
            raise ValueError("Invalid resolution provenance.")
        if (self.peer_ip is None) != (self.peer_port is None):
            raise ValueError("Peer address and port must be recorded together.")
        if address_disposition(self.selected_ip) != "permitted":
            raise ValueError("Selected IP must satisfy destination policy.")
        if self.peer_ip is not None and self.peer_ip != self.selected_ip:
            raise ValueError("Recorded peer must match the selected IP.")
        return self


class WebProbe(WebModel):
    probe_id: UUID
    status: ProbeStatus
    duration_ms: int = Field(ge=0)
    error: ToolError | None = None

    @model_validator(mode="after")
    def check_status(self) -> Self:
        if self.status in {ProbeStatus.COMPLETE, ProbeStatus.SKIPPED_BUDGET}:
            if self.error is not None:
                raise ValueError("Complete or skipped probes cannot report an error.")
        elif self.error is None:
            raise ValueError("Incomplete probes require an error.")
        if self.status == ProbeStatus.SKIPPED_BUDGET and self.duration_ms:
            raise ValueError("Skipped probes cannot report elapsed work.")
        return self


class WebInventory[P: WebProbe](WebModel):
    hostname: WebHostname
    registrable_domain: WebHostname
    t01_execution_id: UUID
    resolver: ResolverConfig
    policy_version: str = POLICY_VERSION
    config_version: str = CONFIG_VERSION
    planned_count: int
    attempted_count: int
    completed_count: int
    failed_count: int
    skipped_count: int
    inventory_complete: bool
    probes: tuple[P, ...] = Field(min_length=1, max_length=4)

    @model_validator(mode="after")
    def reconcile(self) -> Self:
        web_hosts(self.hostname, self.registrable_domain)
        require_resolver(self.resolver, True)
        if any(
            first.status == ProbeStatus.SKIPPED_BUDGET
            and second.status != ProbeStatus.SKIPPED_BUDGET
            for first, second in zip(self.probes, self.probes[1:])
        ):
            raise ValueError("Budget-skipped probes must end the plan.")
        completed = sum(probe.status == ProbeStatus.COMPLETE for probe in self.probes)
        skipped = sum(probe.status == ProbeStatus.SKIPPED_BUDGET for probe in self.probes)
        planned = len(self.probes)
        if (
            (
                self.planned_count,
                self.attempted_count,
                self.completed_count,
                self.failed_count,
                self.skipped_count,
                self.inventory_complete,
            )
            != (
                planned,
                planned - skipped,
                completed,
                planned - skipped - completed,
                skipped,
                completed == planned,
            )
            or len({probe.probe_id for probe in self.probes}) != planned
            or (self.policy_version, self.config_version) != (POLICY_VERSION, CONFIG_VERSION)
        ):
            raise ValueError("Probe inventory does not reconcile.")
        return self
