"""T04 verified TLS and isolated certificate diagnostics."""

import ssl
from collections.abc import Callable, Iterable
from concurrent.futures import CancelledError
from datetime import UTC, datetime
from hashlib import sha256
from math import floor
from time import monotonic
from typing import Literal
from uuid import uuid4

from cryptography import x509

from ..models.evidence import Evidence
from ..models.tls import (
    MAX_TLS_OUTPUT,
    CertificateResult,
    TLSAttempt,
    TLSProbe,
    TLSRequest,
    TLSResult,
    Validity,
    VerifyReason,
)
from ..models.tool import ToolError, ToolResult, ToolStatus
from ..models.web import ProbeStatus
from ..network.budget import Budget
from ..network.destination import (
    Destination,
    DestinationDenied,
    DestinationResolutionError,
    DestinationResolutionTimeout,
)
from ..network.resolver import DnspythonResolver, Resolver
from ..network.transport import ConnectionTrace, tls_context, trust_bundle
from . import _web

_MAX_DER = 128 * 1024
_MAX_FIELD_BYTES = 4096
_MAX_SAN_BYTES = 64 * 1024

# OpenSSL X509_V_ERR codes. Only categorize the reported verification failure.
_VERIFY_REASONS: dict[int, VerifyReason] = {
    9: "not_yet_valid",
    10: "expired",
    62: "hostname_mismatch",
    64: "hostname_mismatch",
    2: "untrusted",
    18: "untrusted",
    19: "untrusted",
    20: "untrusted",
    21: "untrusted",
    27: "untrusted",
    28: "untrusted",
}


def _certificate(der: bytes, observed: datetime) -> CertificateResult:
    if not der or len(der) > _MAX_DER:
        raise ValueError("Certificate missing or exceeds the DER limit.")
    leaf = x509.load_der_x509_certificate(der)
    omitted = False

    def display(text: str) -> str:
        nonlocal omitted
        safe = "".join(char if char.isprintable() else "\ufffd" for char in text)
        encoded = safe.encode("utf-8")
        omitted |= len(encoded) > _MAX_FIELD_BYTES
        return encoded[:_MAX_FIELD_BYTES].decode("utf-8", errors="ignore")

    names: Iterable[x509.GeneralName]
    try:
        names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        names = ()
    dns_sans: list[str] = []
    other_count = 0
    san_bytes = 0
    for name in names:
        if not isinstance(name, x509.DNSName):
            other_count += 1
            continue
        size = len(name.value.encode("utf-8"))
        if (
            len(dns_sans) == 256
            or size > _MAX_FIELD_BYTES
            or san_bytes + size > _MAX_SAN_BYTES
            or not name.value.isprintable()
        ):
            omitted = True
            continue
        dns_sans.append(name.value)
        san_bytes += size
    before, after = leaf.not_valid_before_utc, leaf.not_valid_after_utc
    seconds = floor((after - observed).total_seconds())
    expired, future = observed >= after, observed < before
    validity: Validity = "expired" if expired else "not_yet_valid" if future else "valid"
    return CertificateResult(
        sha256=sha256(der).hexdigest(),
        serial_hex=format(leaf.serial_number, "x"),
        subject=display(leaf.subject.rfc4514_string()),
        issuer=display(leaf.issuer.rfc4514_string()),
        dns_sans=tuple(dns_sans),
        other_san_count=other_count,
        fields_omitted=omitted,
        not_before=before,
        not_after=after,
        observed_at=observed,
        validity_period=validity,
        seconds_until_expiry=seconds,
        days_until_expiry=seconds // 86400,
        is_expired=expired,
        is_not_yet_valid=future,
    )


def _attempt_evidence(plan: _web.Plan, probe: TLSProbe, attempt: TLSAttempt) -> list[Evidence]:
    cert = attempt.certificate
    return _web.facts(
        plan,
        probe.hostname,
        "T04",
        attempt.observed_at,
        probe.probe_id,
        attempt.attempt_id,
        attempt.peer,
        {
            "tls.handshake_completed": attempt.tls_handshake_completed,
            "tls.verification_passed": attempt.verification_passed,
            "tls.verify_reason": attempt.verify_reason,
            "tls.negotiated_version": attempt.negotiated_version,
            "tls.cipher": attempt.cipher,
            "tls.certificate.sha256": cert.sha256 if cert else None,
            "tls.certificate.not_before": cert.not_before.isoformat()
            if cert and cert.not_before
            else None,
            "tls.certificate.not_after": cert.not_after.isoformat()
            if cert and cert.not_after
            else None,
            "tls.certificate.days_until_expiry": cert.days_until_expiry if cert else None,
            "tls.certificate.expired": cert.is_expired if cert else None,
        },
        mode=attempt.mode,
        trust_store=attempt.trust_store,
        trust_store_version=attempt.trust_store_version,
        trust_store_sha256=attempt.trust_store_sha256,
        tls_policy_version=attempt.tls_policy_version,
        verified=frozenset({"tls.verification_passed"}),
        inferred={
            "tls.certificate.days_until_expiry": ("tls.certificate.not_after",),
            "tls.certificate.expired": ("tls.certificate.not_after",),
        },
    )


class TLSChecker:
    def __init__(
        self,
        resolver: Resolver | None = None,
        *,
        clock: Callable[[], float] = monotonic,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._resolver = resolver if resolver is not None else DnspythonResolver()
        self._clock = clock
        self._now = now

    def execute(self, request: TLSRequest) -> ToolResult[TLSResult]:
        start = self._clock()
        budget = Budget(start + request.timeout, self._clock)
        result = _web.envelope(ToolResult[TLSResult], "T04", self._now())
        try:
            plan = _web.plan(request, self._resolver, budget)
            result.target = plan.hostname
            probes: list[TLSProbe] = []
            for host in plan.hosts:
                try:
                    probe = self._probe(plan, host, budget, request.diagnostic)
                except CancelledError:
                    raise
                except Exception:
                    probe = TLSProbe.model_validate(
                        {
                            "probe_id": uuid4(),
                            "hostname": host,
                            "status": ProbeStatus.TRANSPORT_ERROR,
                            "duration_ms": 0,
                            "error": _web.error("probe_construction_failed"),
                        }
                    )
                probes.append(probe)
            result.status = _web.outcome(
                probes,
                any(
                    p.tls_available
                    or (p.verified_attempt and p.verified_attempt.verification_passed is False)
                    for p in probes
                ),
                budget,
            )
            inventory_counts = _web.counts(probes)
            evidence_failed = False
            for probe in probes:
                for attempt in (probe.verified_attempt, probe.diagnostic_attempt):
                    if attempt is None:
                        continue
                    try:
                        result.evidence.extend(_attempt_evidence(plan, probe, attempt))
                    except CancelledError:
                        raise
                    except Exception:
                        evidence_failed = True
            try:
                result.data = _web.construct(
                    TLSResult,
                    hostname=plan.hostname,
                    registrable_domain=plan.domain,
                    t01_execution_id=plan.t01_id,
                    resolver=plan.resolver,
                    probes=tuple(probes),
                    inventory_complete=result.status == ToolStatus.SUCCESS,
                    **inventory_counts,
                )
            except CancelledError:
                raise
            except Exception:
                _web.construction_problem(result, "inventory_construction_failed")
            if evidence_failed:
                _web.construction_problem(result, "evidence_construction_failed")
            if len(result.model_dump_json().encode("utf-8")) + 1 > MAX_TLS_OUTPUT:
                result.data, result.evidence = None, []
                _web.rejected(result, ValueError())
        except CancelledError:
            raise
        except Exception as exc:
            _web.rejected(result, exc)
        result.duration_ms = _web.elapsed(budget, start)
        return result

    def _probe(
        self,
        plan: _web.Plan,
        host: str,
        budget: Budget,
        diagnostic: bool,
    ) -> TLSProbe:
        start = budget.clock()
        probe_id = uuid4()
        if not budget.remaining():
            return TLSProbe(
                probe_id=probe_id,
                hostname=host,
                status=ProbeStatus.SKIPPED_BUDGET,
                duration_ms=0,
            )
        first, status = self._attempt(plan, host, budget.limit(10), "verified")
        second = None
        diagnostic_outcome = "not_eligible"
        diagnostic_error = None
        if first.verification_passed is False:
            if not diagnostic:
                diagnostic_outcome = "disabled"
            elif not budget.remaining():
                diagnostic_outcome = "skipped_budget"
            else:
                try:
                    second, status = self._attempt(plan, host, budget.limit(10), "diagnostic")
                    diagnostic_outcome = "attempted"
                except CancelledError:
                    raise
                except Exception:
                    diagnostic_outcome = "construction_failed"
                    diagnostic_error = _web.error("attempt_construction_failed")
        available = first.tls_handshake_completed is True or (
            second is not None and second.tls_handshake_completed is True
        )
        if status != ProbeStatus.COMPLETE and (available or first.verification_passed is False):
            status = ProbeStatus.PARTIAL
        problem = (
            (second.error if second else first.error) if status != ProbeStatus.COMPLETE else None
        )
        return _web.construct(
            TLSProbe,
            probe_id=probe_id,
            hostname=host,
            status=status,
            duration_ms=_web.elapsed(budget, start),
            verified_attempt=first,
            diagnostic_attempt=second,
            diagnostic_outcome=diagnostic_outcome,
            tls_available=True if available else None,
            error=diagnostic_error or problem,
        )

    def _attempt(
        self,
        plan: _web.Plan,
        host: str,
        budget: Budget,
        mode: Literal["verified", "diagnostic"],
    ) -> tuple[TLSAttempt, ProbeStatus]:
        start = budget.clock()
        started_at = observed = self._now()
        trace = ConnectionTrace()
        verification = verified_check = None
        verify_code = None
        verify_reason: VerifyReason | None = None
        trust_version = trust_hash = None
        negotiated = cipher = None
        alpn: Literal["http/1.1"] | None = None
        certificate = None
        problem: ToolError | None = None
        status = ProbeStatus.COMPLETE
        try:
            budget.require_remaining()
            if mode == "verified":
                _, trust_version, trust_hash = trust_bundle()
            context = tls_context(diagnostic=mode == "diagnostic")
            with plan.transport.tls(
                Destination(host, "https", 443), budget, trace, context
            ) as sock:
                observed = self._now()
                if mode == "verified":
                    verification = verified_check = True
                negotiated = sock.version()
                suite = sock.cipher()
                cipher = suite[0] if suite else None
                if sock.selected_alpn_protocol() == "http/1.1":
                    alpn = "http/1.1"
                try:
                    certificate = _certificate(sock.getpeercert(binary_form=True) or b"", observed)
                    budget.require_remaining()
                except ValueError:
                    problem = _web.error("certificate_parse_failed")
                    status = ProbeStatus.PARTIAL
                if certificate is not None and certificate.fields_omitted:
                    problem = _web.error("certificate_fields_omitted")
                    status = ProbeStatus.PARTIAL
        except CancelledError:
            raise
        except Exception as exc:
            if not trace.handshake_completed:
                observed = self._now()
            if isinstance(exc, (TimeoutError, DestinationResolutionTimeout)):
                certificate = None
                status, problem = (
                    ProbeStatus.TIMEOUT,
                    _web.error("operation_timeout", retryable=True),
                )
            elif isinstance(exc, ssl.SSLCertVerificationError) and mode == "verified":
                verification = False
                verify_code = getattr(exc, "verify_code", None)
                verify_reason = (
                    _VERIFY_REASONS.get(verify_code, "other") if verify_code else "other"
                )
                status, problem = ProbeStatus.PARTIAL, _web.error("tls_verification_failed")
            elif isinstance(exc, DestinationDenied):
                status, problem = ProbeStatus.BLOCKED, _web.error("destination_denied")
            elif isinstance(exc, ssl.SSLError):
                status, problem = ProbeStatus.PROTOCOL_ERROR, _web.error("tls_protocol_error")
            elif isinstance(exc, DestinationResolutionError):
                status, problem = (
                    ProbeStatus.TRANSPORT_ERROR,
                    _web.error(
                        "resolution_failed",
                        retryable=True,
                    ),
                )
            elif isinstance(exc, OSError):
                status, problem = (
                    ProbeStatus.TRANSPORT_ERROR,
                    _web.error(
                        "transport_error",
                        retryable=True,
                    ),
                )
            else:
                status, problem = ProbeStatus.TRANSPORT_ERROR, _web.error("internal_error")
        return _web.construct(
            TLSAttempt,
            attempt_id=uuid4(),
            mode=mode,
            started_at=started_at,
            observed_at=observed,
            duration_ms=_web.elapsed(budget, start),
            peer=trace.peer,
            tcp_connected=trace.tcp_connected,
            tls_handshake_completed=trace.handshake_completed,
            verification_passed=verification,
            verify_code=verify_code,
            verify_reason=verify_reason,
            trust_valid=verified_check,
            chain_valid=verified_check,
            hostname_valid=verified_check,
            trust_store="certifi" if trust_hash else None,
            trust_store_version=trust_version,
            trust_store_sha256=trust_hash,
            negotiated_version=negotiated,
            cipher=cipher,
            alpn=alpn,
            certificate=certificate,
            error=problem,
        ), status
