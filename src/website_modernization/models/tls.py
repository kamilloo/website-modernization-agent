from math import floor
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import Field, StrictBool, model_validator

from .common import UtcDatetime
from .tool import ToolError
from .web import (
    TLS_POLICY,
    PeerObservation,
    ProbeStatus,
    WebHostname,
    WebInventory,
    WebModel,
    WebProbe,
    WebRequest,
    distinct_proofs,
    web_hosts,
)

MAX_TLS_OUTPUT = 1024 * 1024
type VerifyReason = Literal["expired", "not_yet_valid", "hostname_mismatch", "untrusted", "other"]
type Validity = Literal["valid", "expired", "not_yet_valid", "unknown"]


class TLSRequest(WebRequest):
    timeout: Annotated[float, Field(strict=True, gt=0, le=120)] = 30.0
    diagnostic: StrictBool = True


class CertificateResult(WebModel):
    sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    serial_hex: str = Field(pattern=r"^-?[a-f0-9]+$", max_length=128)
    subject: str = Field(max_length=4096)
    issuer: str = Field(max_length=4096)
    dns_sans: tuple[Annotated[str, Field(max_length=4096)], ...] = Field(max_length=256)
    other_san_count: int = Field(ge=0)
    fields_omitted: bool
    not_before: UtcDatetime | None
    not_after: UtcDatetime | None
    observed_at: UtcDatetime
    validity_period: Validity
    seconds_until_expiry: int | None
    days_until_expiry: int | None
    is_expired: bool | None
    is_not_yet_valid: bool | None

    @model_validator(mode="after")
    def check_time(self) -> Self:
        seconds = (
            floor((self.not_after - self.observed_at).total_seconds()) if self.not_after else None
        )
        expired = self.observed_at >= self.not_after if self.not_after is not None else None
        future = self.observed_at < self.not_before if self.not_before is not None else None
        state = "unknown"
        if expired:
            state = "expired"
        elif future:
            state = "not_yet_valid"
        elif expired is False and future is False:
            state = "valid"
        if (
            self.seconds_until_expiry,
            self.days_until_expiry,
            self.is_expired,
            self.is_not_yet_valid,
            self.validity_period,
        ) != (
            seconds,
            seconds // 86400 if seconds is not None else None,
            expired,
            future,
            state,
        ) or (self.not_before and self.not_after and self.not_before > self.not_after):
            raise ValueError("Certificate validity fields do not reconcile.")
        return self


class TLSAttempt(WebModel):
    attempt_id: UUID
    mode: Literal["verified", "diagnostic"]
    started_at: UtcDatetime
    observed_at: UtcDatetime
    duration_ms: int = Field(ge=0)
    peer: PeerObservation | None = None
    tcp_connected: bool | None = None
    tls_handshake_completed: bool | None = None
    verification_passed: bool | None = None
    verify_code: int | None = None
    verify_reason: VerifyReason | None = None
    trust_valid: bool | None = None
    chain_valid: bool | None = None
    hostname_valid: bool | None = None
    trust_store: Literal["certifi"] | None = None
    trust_store_version: str | None = None
    trust_store_sha256: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    tls_policy_version: Literal["1.0"] = TLS_POLICY
    negotiated_version: str | None = Field(default=None, max_length=100)
    cipher: str | None = Field(default=None, max_length=100)
    alpn: Literal["http/1.1"] | None = None
    certificate: CertificateResult | None = None
    error: ToolError | None = None

    @model_validator(mode="after")
    def check_mode(self) -> Self:
        checks = (self.trust_valid, self.chain_valid, self.hostname_valid)
        trust = (self.trust_store, self.trust_store_version, self.trust_store_sha256)
        completed = self.tls_handshake_completed is True
        connected = self.tcp_connected is True
        failure = self.verification_passed is False
        if (
            ((self.peer is not None and self.peer.peer_port == 443) != connected)
            or (self.peer is not None and self.peer.peer_port not in {None, 443})
            or (self.tls_handshake_completed is not None and not connected)
            or (self.mode == "verified" and completed != (self.verification_passed is True))
            or (any(value is None for value in trust) and any(value is not None for value in trust))
            or (self.mode == "verified" and connected and trust[0] is None)
            or (failure and (self.error is None or self.error.code != "tls_verification_failed"))
            or (
                self.error is None
                and (
                    not completed
                    or self.certificate is None
                    or self.certificate.fields_omitted
                    or self.certificate.not_before is None
                    or self.certificate.not_after is None
                    or self.negotiated_version is None
                    or self.cipher is None
                )
            )
            or (
                self.mode == "diagnostic"
                and (
                    self.verification_passed is not None or any(item is not None for item in trust)
                )
            )
            or (
                self.verification_passed is True
                and (
                    self.tls_handshake_completed is not True
                    or checks != (True, True, True)
                    or any(item is None for item in trust)
                )
            )
            or (self.verification_passed is not True and checks != (None, None, None))
            or ((self.verify_reason is not None) != (self.verification_passed is False))
            or (self.verify_code is not None and self.verify_reason is None)
            or (self.verification_passed is False and self.tls_handshake_completed is not False)
            or (self.tcp_connected is True and (self.peer is None or self.peer.peer_port != 443))
            or (self.tls_handshake_completed is True and self.tcp_connected is not True)
            or (
                self.tls_handshake_completed is not True
                and any(
                    item is not None
                    for item in (
                        self.certificate,
                        self.negotiated_version,
                        self.cipher,
                        self.alpn,
                    )
                )
            )
            or (self.certificate is not None and self.certificate.observed_at != self.observed_at)
        ):
            raise ValueError("TLS attempt has incompatible verification or observation fields.")
        return self


class TLSProbe(WebProbe):
    hostname: WebHostname
    port: Literal[443] = 443
    verified_attempt: TLSAttempt | None = None
    diagnostic_attempt: TLSAttempt | None = None
    tls_available: Literal[True] | None = None

    diagnostic_outcome: Literal[
        "not_eligible", "disabled", "skipped_budget", "construction_failed", "attempted"
    ] = "not_eligible"

    @model_validator(mode="after")
    def check_attempts(self) -> Self:
        first = self.verified_attempt
        second = self.diagnostic_attempt
        eligible = first is not None and first.verification_passed is False
        available = any(
            attempt is not None and attempt.tls_handshake_completed is True
            for attempt in (first, second)
        )
        last = second or first
        complete = last is not None and last.error is None
        failure_status = (
            {
                "destination_denied": ProbeStatus.BLOCKED,
                "operation_timeout": ProbeStatus.TIMEOUT,
                "tls_protocol_error": ProbeStatus.PROTOCOL_ERROR,
            }.get(self.error.code, ProbeStatus.TRANSPORT_ERROR)
            if self.error is not None
            else None
        )
        distinct_proofs(
            attempt.peer
            for attempt in (first, second)
            if attempt is not None and attempt.peer is not None
        )
        if (
            (
                first is None
                and self.status != ProbeStatus.SKIPPED_BUDGET
                and not (
                    self.status == ProbeStatus.TRANSPORT_ERROR
                    and self.error is not None
                    and self.error.code == "probe_construction_failed"
                )
            )
            or (
                first is not None
                and (first.mode != "verified" or self.status == ProbeStatus.SKIPPED_BUDGET)
            )
            or (self.diagnostic_outcome != "not_eligible") != eligible
            or ((self.diagnostic_outcome == "attempted") != (second is not None))
            or (
                second is not None
                and (
                    second.mode != "diagnostic"
                    or not eligible
                    or first is None
                    or first.attempt_id == second.attempt_id
                )
            )
            or (self.tls_available is True) != available
            or (self.status == ProbeStatus.COMPLETE) != complete
            or (self.status == ProbeStatus.PARTIAL) != (not complete and (available or eligible))
            or (
                not (complete or available or eligible)
                and self.status not in {ProbeStatus.SKIPPED_BUDGET, failure_status}
            )
            or (
                last is not None
                and not complete
                and self.diagnostic_outcome != "construction_failed"
                and self.error != last.error
            )
            or (
                self.diagnostic_outcome == "construction_failed"
                and (self.error is None or self.error.code != "attempt_construction_failed")
            )
        ):
            raise ValueError("TLS probe attempts do not reconcile.")
        return self


class TLSResult(WebInventory[TLSProbe]):
    probes: tuple[TLSProbe, ...] = Field(min_length=1, max_length=2)

    @model_validator(mode="after")
    def check_plan(self) -> Self:
        if tuple(probe.hostname for probe in self.probes) != web_hosts(
            self.hostname, self.registrable_domain
        ):
            raise ValueError("TLS probes must follow the deterministic plan.")
        attempts = [
            attempt
            for probe in self.probes
            for attempt in (probe.verified_attempt, probe.diagnostic_attempt)
            if attempt is not None
        ]
        if len({attempt.attempt_id for attempt in attempts}) != len(attempts):
            raise ValueError("TLS attempt identifiers must be unique.")
        distinct_proofs(attempt.peer for attempt in attempts if attempt.peer is not None)
        return self
