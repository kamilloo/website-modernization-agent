from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import Field, model_validator

from ..network.policy import CONFIG_VERSION, POLICY_VERSION, ResolverConfig
from .common import UtcDatetime
from .http import SHA256, StatusCode
from .tool import ToolError
from .web import PeerObservation, WebHostname, WebModel, WebOrigin, WebRequest, distinct_proofs

MAX_REGISTRATION_OUTPUT = 512 * 1024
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
    trust_store_version: str | None = None
    trust_store_sha256: SHA256 | None = None
    redirect: Literal["followed", "denied", "loop", "limit"] | None = None

    @model_validator(mode="after")
    def check_transport(self) -> Self:
        if (
            not self.origin.startswith("https://")
            or (self.peer and self.peer.peer_port not in {None, 443})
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
    registration_state: Literal["registered", "not_found", "unknown"] = "unknown"
    registry_state: (
        Literal["registered", "reserved", "expired", "blocked", "delete blocked", "book blocked"]
        | None
    ) = None
    registrar: Annotated[str, Field(min_length=1, max_length=256)] | None = None
    statuses: tuple[Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9 -]{0,63}$")], ...] | None = (
        Field(default=None, max_length=64)
    )
    nameservers: tuple[WebHostname, ...] | None = Field(default=None, max_length=64)
    events: tuple[RegistrationEvent, ...] = Field(default=(), max_length=128)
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
        state = {"found": "registered", "not_found": "not_found"}.get(self.outcome, "unknown")
        if (
            self.hostname != self.registrable_domain
            and not self.hostname.endswith("." + self.registrable_domain)
        ) or (
            (self.policy_version, self.config_version) != (POLICY_VERSION, CONFIG_VERSION)
            or (self.registry_id is None) != (self.source_origin is None)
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
            or self.registration_state != state
            or (self.retry_after_seconds is not None and self.outcome != "rate_limited")
            or (
                state != "registered"
                and (
                    self.events
                    or any(
                        item is not None
                        for item in (
                            self.registry_state,
                            self.registrar,
                            self.statuses,
                            self.nameservers,
                        )
                    )
                )
            )
            or any(last is None or event.source != last.origin for event in self.events)
        ):
            raise ValueError("Registration observation does not reconcile.")
        conflicts: list[Action] = []
        for action, value in zip(
            ACTIONS, (self.registered_at, self.last_changed_at, self.expires_at), strict=True
        ):
            dates = {event.date for event in self.events if event.action == action}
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
