"""T03 observes bounded HTTP/1.1 responses and follows policy-approved redirects."""

import re
import ssl
from base64 import b64encode
from collections.abc import Callable
from concurrent.futures import CancelledError
from contextlib import closing
from datetime import UTC, datetime
from hashlib import sha256
from time import monotonic
from typing import Literal, cast
from urllib.parse import urljoin, urlsplit, urlunsplit
from uuid import UUID, uuid4

import h11
import httpx
from pydantic import JsonValue

from ..models.domain import WebScheme
from ..models.evidence import Evidence, EvidenceType
from ..models.http import (
    HTML_TYPES,
    MAX_HTTP_OUTPUT,
    REDIRECT_CODES,
    HttpArtifact,
    HTTPHop,
    HTTPProbe,
    HTTPRequest,
    HTTPResult,
    RedirectOutcome,
    ResponseHeader,
)
from ..models.tool import ToolError, ToolResult, ToolStatus
from ..models.web import TLS_POLICY, WEB_SCHEMES, ProbeStatus
from ..network.budget import Budget
from ..network.destination import (
    Destination,
    DestinationDenied,
    DestinationResolutionError,
    DestinationResolutionTimeout,
)
from ..network.http import (
    Body,
    InvalidResponse,
    PinnedHTTPTransport,
    ResponseLimit,
    media_type,
)
from ..network.pilot import PilotStop, active
from ..network.policy import checked_hostname
from ..network.resolver import DnspythonResolver, Resolver
from ..network.transport import ConnectionTrace
from . import _web

_MEDIA = re.compile(r"[a-z0-9!#$&^_.+-]{1,60}/[a-z0-9!#$&^_.+-]{1,60}")
_CHARSET = re.compile(r'[;] *charset *= *"?([a-z0-9._-]{1,40})"?(?= *[;]| *$)', re.I)
_UNSAFE_LOCATION = re.compile(
    r"[^!-~]|\\|%(?![0-9a-f]{2})|%(?:0[0-9a-f]|1[0-9a-f]|7f|2f|5c|25)", re.I
)


_PERCENT = re.compile(r"%[0-9A-Fa-f]{2}")
_UNRESERVED = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")


def _canonical_escape(match: re.Match[str]) -> str:
    escaped = match[0]
    character = chr(int(escaped[1:], 16))
    return character if character in _UNRESERVED else escaped.upper()


def _problem(exc: Exception) -> tuple[ProbeStatus, ToolError]:
    if isinstance(exc, (TimeoutError, DestinationResolutionTimeout)):
        return ProbeStatus.TIMEOUT, _web.error("operation_timeout", retryable=True)
    if isinstance(exc, ssl.SSLCertVerificationError):
        return ProbeStatus.TLS_VERIFICATION_FAILED, _web.error("tls_verification_failed")
    if isinstance(exc, DestinationDenied):
        return ProbeStatus.BLOCKED, _web.error("destination_denied")
    if isinstance(exc, DestinationResolutionError):
        return ProbeStatus.TRANSPORT_ERROR, _web.error("resolution_failed", retryable=True)
    if isinstance(exc, ResponseLimit):
        return ProbeStatus.LIMIT_EXCEEDED, _web.error("response_limit")
    if isinstance(exc, (h11.ProtocolError, InvalidResponse)):
        return ProbeStatus.INVALID_RESPONSE, _web.error("invalid_http_response")
    if isinstance(exc, ssl.SSLError):
        return ProbeStatus.TRANSPORT_ERROR, _web.error("tls_protocol_error")
    if isinstance(exc, OSError):
        return ProbeStatus.TRANSPORT_ERROR, _web.error("transport_error", retryable=True)
    return ProbeStatus.TRANSPORT_ERROR, _web.error("internal_error")


def _safe_headers(headers: httpx.Headers) -> tuple[ResponseHeader, ...]:
    safe = []
    for key, raw in headers.raw:
        name = key.decode("ascii").lower()
        value = raw.decode("latin-1").strip(" \t")
        if len(value) > 1024 or any(not 32 <= ord(char) <= 126 for char in value):
            continue
        if name == "content-type":
            value = value.partition(";")[0].strip().lower()
            if _MEDIA.fullmatch(value):
                safe.append(ResponseHeader(name="content-type", value=value))
        elif name == "content-length" and re.fullmatch(r"[0-9]{1,19}", value):
            safe.append(ResponseHeader(name="content-length", value=value))
        elif name == "content-encoding":
            safe.append(
                ResponseHeader(
                    name="content-encoding",
                    value=value.lower()
                    if value.lower() in {"identity", "gzip", "deflate", "br", "zstd", "compress"}
                    else "[redacted]",
                )
            )
        elif name == "server":
            safe.append(ResponseHeader(name="server", value="[redacted]"))
        elif name == "x-powered-by":
            safe.append(ResponseHeader(name="x-powered-by", value="[redacted]"))
        elif name == "cache-control" and re.fullmatch(
            r"(?:[a-z-]+(?:=[0-9]{1,12})?)(?:, *(?:[a-z-]+(?:=[0-9]{1,12})?))*", value, re.I
        ):
            directives = value.lower().split(",")
            if all(
                item.strip().split("=")[0]
                in {
                    "max-age",
                    "s-maxage",
                    "no-store",
                    "no-cache",
                    "private",
                    "public",
                    "must-revalidate",
                    "proxy-revalidate",
                    "immutable",
                    "stale-while-revalidate",
                    "stale-if-error",
                    "no-transform",
                }
                for item in directives
            ):
                safe.append(ResponseHeader(name="cache-control", value=value))
        elif name == "strict-transport-security" and re.fullmatch(
            r"max-age=[0-9]{1,12}(?:; *(?:includeSubDomains|preload))*", value, re.I
        ):
            safe.append(ResponseHeader(name="strict-transport-security", value=value))
    return tuple(safe)


def _redirect(
    current: str,
    locations: list[str],
    budget: Budget,
) -> tuple[RedirectOutcome, str | None, str | None]:
    budget.require_remaining()
    if not locations or locations == [""]:
        return "missing_location", None, None
    if len(locations) != 1:
        return "invalid", None, None
    raw = locations[0]
    if len(raw) > 8192 or _UNSAFE_LOCATION.search(raw) or raw.startswith("///"):
        return "invalid", None, None
    try:
        original = urlsplit(raw)
        if original.scheme and not original.netloc:
            return "invalid", None, None
        parsed = urlsplit(urljoin(current, raw))
        if parsed.scheme not in WEB_SCHEMES or parsed.hostname is None:
            return "blocked", None, None
        port = 443 if parsed.scheme == "https" else 80
        hostname = checked_hostname(parsed.hostname.lower())
        if (
            parsed.username is not None
            or parsed.password is not None
            or parsed.netloc.lower() not in {hostname, f"{hostname}:{port}"}
        ):
            return "blocked", None, None
        path = _PERCENT.sub(_canonical_escape, parsed.path) or "/"
        if path.startswith("//"):
            return "invalid", None, None
        origin = f"{parsed.scheme}://{hostname}"
        if "?" in raw.split("#", 1)[0] or parsed.query:
            return "blocked", None, origin
        candidate = str(httpx.URL(urlunsplit((parsed.scheme, hostname, path, "", ""))))
        _web.validated_identity(candidate, budget)
        budget.require_remaining()
        return "followed", candidate, origin
    except (ValueError, httpx.InvalidURL):
        return "invalid", None, None
    except _web.PreflightError as exc:
        if exc.status == ToolStatus.BLOCKED:
            return "blocked", None, None
        raise


def _evidence(
    plan: _web.Plan, probe: HTTPProbe, artifacts: dict[UUID, HttpArtifact]
) -> list[Evidence]:
    evidence: list[Evidence] = []
    for hop in probe.hops:
        artifact = artifacts.get(hop.artifact_id) if hop.artifact_id else None
        fields: dict[str, JsonValue] = {
            "http.status_code": hop.status_code,
            "http.content_type": hop.content_type,
            "http.tls_verified": hop.tls_verified,
            "http.duration_ms": hop.duration_ms,
            "http.body_outcome": hop.body_outcome,
            "http.redirect_target": hop.redirect_target,
            "http.artifact.sha256": artifact.sha256 if artifact else None,
        }
        evidence.extend(
            _web.facts(
                plan,
                hop.origin,
                "T03",
                hop.observed_at,
                probe.probe_id,
                hop.hop_id,
                hop.peer,
                fields,
                trust_store="certifi" if hop.trust_store_version else None,
                trust_store_version=hop.trust_store_version,
                trust_store_sha256=hop.trust_store_sha256,
                tls_policy_version=hop.tls_policy_version,
                inferred={"http.body_outcome": ("http.status_code", "http.content_type")},
                verified=frozenset({"http.tls_verified"}),
            )
        )
    if probe.hops:
        last = probe.hops[-1]
        support = [
            item.evidence_id
            for item in evidence
            if item.attribute in {"http.status_code", "http.redirect_target"}
            and item.evidence_type == EvidenceType.OBSERVED
        ]
        summary = _web.facts(
            plan,
            probe.initial_origin,
            "T03",
            last.observed_at,
            probe.probe_id,
            last.hop_id,
            last.peer,
            {
                "http.redirect_outcome": probe.redirect_outcome,
                "http.downgrade": probe.downgrade,
            },
            trust_store="certifi" if last.trust_store_version else None,
            trust_store_version=last.trust_store_version,
            trust_store_sha256=last.trust_store_sha256,
            tls_policy_version=last.tls_policy_version,
            inferred={"http.redirect_outcome": (), "http.downgrade": ()},
        )
        for item in summary:
            if item.evidence_type == EvidenceType.INFERRED:
                item.supporting_evidence_ids = support
        evidence.extend(summary)
    return evidence


class HTTPChecker:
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

    def execute(self, request: HTTPRequest) -> ToolResult[HTTPResult]:
        start = self._clock()
        budget = Budget(start + request.timeout, self._clock)
        result = _web.envelope(ToolResult[HTTPResult], "T03", self._now())
        try:
            plan = _web.plan(request, self._resolver, budget)
            result.target = plan.hostname
            probes: list[HTTPProbe] = []
            artifacts: list[HttpArtifact] = []
            for host in plan.hosts:
                for scheme in WEB_SCHEMES:
                    try:
                        probe, artifact = self._probe(
                            plan, host, scheme, budget, result.execution_id
                        )
                    except CancelledError:
                        raise
                    except Exception:
                        probe, artifact = (
                            HTTPProbe.model_validate(
                                {
                                    "probe_id": uuid4(),
                                    "initial_origin": f"{scheme}://{host}",
                                    "hostname": host,
                                    "scheme": scheme,
                                    "started_at": self._now(),
                                    "status": ProbeStatus.TRANSPORT_ERROR,
                                    "duration_ms": 0,
                                    "error": _web.error("probe_construction_failed"),
                                }
                            ),
                            None,
                        )
                    probes.append(probe)
                    if artifact is not None:
                        artifacts.append(artifact)
            while True:
                result.status = _web.outcome(
                    probes,
                    any(hop.status_code is not None for p in probes for hop in p.hops),
                    budget,
                )
                inventory_counts = _web.counts(probes)
                index = {item.artifact_id: item for item in artifacts}
                result.evidence = []
                evidence_failed = False
                for probe in probes:
                    try:
                        result.evidence.extend(_evidence(plan, probe, index))
                    except CancelledError:
                        raise
                    except Exception:
                        evidence_failed = True
                try:
                    result.data = _web.construct(
                        HTTPResult,
                        hostname=plan.hostname,
                        registrable_domain=plan.domain,
                        t01_execution_id=plan.t01_id,
                        resolver=plan.resolver,
                        probes=tuple(probes),
                        inventory_complete=result.status == ToolStatus.SUCCESS,
                        artifacts=tuple(artifacts),
                        artifacts_omitted=any(
                            hop.artifact_omission is not None
                            for probe in probes
                            for hop in probe.hops
                        ),
                        **inventory_counts,
                    )
                except CancelledError:
                    raise
                except Exception:
                    result.data = None
                    result.evidence = [
                        item for item in result.evidence if item.attribute != "http.artifact.sha256"
                    ]
                    _web.construction_problem(result, "inventory_construction_failed")
                    break
                if evidence_failed:
                    _web.construction_problem(result, "evidence_construction_failed")
                result.duration_ms = _web.elapsed(budget, start)
                encoded_size = len(result.model_dump_json().encode("utf-8")) + 1
                if result.status == ToolStatus.SUCCESS and not budget.remaining():
                    original_size = encoded_size
                    _web.construction_problem(result, "final_processing_timeout", retryable=True)
                    encoded_size = max(
                        original_size, len(result.model_dump_json().encode("utf-8")) + 1
                    )
                if encoded_size <= MAX_HTTP_OUTPUT:
                    return result
                if not artifacts:
                    result.data, result.evidence = None, []
                    raise ResponseLimit

                artifact = artifacts.pop()
                for i, probe in enumerate(probes):
                    if probe.probe_id == artifact.probe_id:
                        hops = tuple(
                            h.model_copy(
                                update={
                                    "artifact_id": None,
                                    "artifact_omission": "aggregate_limit",
                                    "error": _web.error("aggregate_artifact_limit"),
                                }
                            )
                            if h.hop_id == artifact.hop_id
                            else h
                            for h in probe.hops
                        )
                        probes[i] = probe.model_copy(
                            update={
                                "hops": hops,
                                "status": ProbeStatus.PARTIAL,
                                "error": _web.error("aggregate_artifact_limit"),
                            }
                        )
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
        scheme: WebScheme,
        budget: Budget,
        execution_id: UUID,
    ) -> tuple[HTTPProbe, HttpArtifact | None]:
        origin = f"{scheme}://{host}"
        probe_id = uuid4()
        if not budget.remaining():
            return HTTPProbe(
                probe_id=probe_id,
                initial_origin=origin,
                hostname=host,
                scheme=scheme,
                status=ProbeStatus.SKIPPED_BUDGET,
                duration_ms=0,
            ), None
        started_at = self._now()
        start = budget.clock()
        url = origin + "/"
        seen = {url}
        hops: list[HTTPHop] = []
        redirect: RedirectOutcome = "unknown"
        final_origin = None
        final_status = None
        artifact = None
        status = ProbeStatus.TRANSPORT_ERROR
        problem = None
        for index in range(6):
            hop_budget = budget.limit(10)
            hop_start = budget.clock()
            trace = ConnectionTrace()
            hop_id = uuid4()
            url_id = sha256(execution_id.bytes + url.encode("ascii")).hexdigest()
            current = httpx.URL(url)
            current_host = current.raw_host.decode("ascii")
            current_origin = f"{current.scheme}://{current_host}"
            response: httpx.Response | None = None
            body = Body("not_read")
            kind = None
            omission: Literal["deadline", "construction_failed"] | None = None
            headers: tuple[ResponseHeader, ...] = ()
            next_url = None
            redirect_target = None
            observed_at = self._now()
            try:
                current_scheme = cast(WebScheme, current.scheme)
                destination = Destination(
                    current_host, current_scheme, 443 if current_scheme == "https" else 80
                )
                transport = PinnedHTTPTransport(
                    plan.transport, destination, hop_budget, trace, self._now
                )
                with closing(transport.handle_request(httpx.Request("GET", current))) as response:
                    observed_at = cast(datetime, response.extensions["wma_headers_at"])
                    body = cast(Body, response.extensions["wma_body"])
                    kind = media_type(response.headers)
                    if response.status_code not in REDIRECT_CODES:
                        final_origin, final_status = current_origin, response.status_code
                        redirect = "followed" if index else "not_redirected"
                    headers = _safe_headers(response.headers)
                    if response.status_code in REDIRECT_CODES:
                        redirect, next_url, redirect_target = _redirect(
                            url,
                            cast(list[str], response.extensions["wma_locations"]),
                            hop_budget,
                        )
                        if active.get() is not None and next_url is None:
                            raise PilotStop("redirect_outside_scope")
                        if next_url in seen:
                            redirect, next_url = "loop", None
                        elif next_url is not None and index == 5:
                            redirect, next_url = "limit", None
                        if next_url is None:
                            status, problem = (
                                ProbeStatus.PARTIAL,
                                _web.error("redirect_" + redirect),
                            )
                    else:
                        status, problem = ProbeStatus.COMPLETE, None
                        if body.outcome in {
                            "error",
                            "truncated",
                            "unsupported",
                            "unknown_content_type",
                        }:
                            status = ProbeStatus.PARTIAL
                            problem = (
                                _problem(body.error)[1]
                                if body.error
                                else _web.error(
                                    "unknown_content_type"
                                    if body.outcome == "unknown_content_type"
                                    else "unsupported_content_encoding"
                                )
                            )
                        hop_budget.require_remaining()
                        if body.content is not None:
                            artifact = self._artifact(
                                probe_id,
                                hop_id,
                                origin,
                                current_origin,
                                observed_at,
                                response,
                                body,
                            )
                            hop_budget.require_remaining()
                    hop_budget.require_remaining()
            except CancelledError:
                raise
            except Exception as exc:
                status, problem = _problem(exc)
                if response is not None or any(hop.status_code is not None for hop in hops):
                    status = ProbeStatus.PARTIAL
                if body.content is not None and (isinstance(exc, TimeoutError) or artifact is None):
                    artifact = None
                    omission = (
                        "deadline" if isinstance(exc, TimeoutError) else "construction_failed"
                    )
                if index and response is None and isinstance(exc, DestinationDenied):
                    redirect = "blocked"
                if next_url is not None:
                    next_url = None
                    redirect = "unknown"

            encodings = [h.value for h in headers if h.name == "content-encoding"]
            lengths = [h.value for h in headers if h.name == "content-length"]
            verified = None
            if current.scheme == "https":
                if trace.handshake_completed:
                    verified = True
                elif problem is not None and problem.code == "tls_verification_failed":
                    verified = False
            hops.append(
                _web.construct(
                    HTTPHop,
                    hop_id=hop_id,
                    origin=current_origin,
                    url_id=url_id,
                    status_code=response.status_code if response is not None else None,
                    observed_at=observed_at,
                    duration_ms=_web.elapsed(budget, hop_start),
                    headers=headers,
                    content_type=kind,
                    content_encoding=encodings[0] if len(encodings) == 1 else None,
                    content_length=int(lengths[0]) if len(lengths) == 1 else None,
                    peer=trace.peer,
                    tls_verified=verified,
                    tls_policy_version=TLS_POLICY if current.scheme == "https" else None,
                    trust_store_version=trace.trust_store_version,
                    trust_store_sha256=trace.trust_store_sha256,
                    redirect_target=redirect_target,
                    body_outcome=body.outcome,
                    artifact_id=artifact.artifact_id if artifact else None,
                    artifact_omission=omission,
                    error=problem if next_url is None else None,
                )
            )
            if next_url is None:
                if status == ProbeStatus.COMPLETE and not hop_budget.remaining():
                    status, problem = _problem(TimeoutError())
                    status = ProbeStatus.PARTIAL
                    hops[-1] = hops[-1].model_copy(
                        update={
                            "error": problem,
                            "artifact_id": None,
                            "artifact_omission": "deadline" if artifact is not None else None,
                        }
                    )
                    artifact = None
                break
            url = next_url
            seen.add(url)
        return _web.construct(
            HTTPProbe,
            probe_id=probe_id,
            initial_origin=origin,
            hostname=host,
            scheme=scheme,
            status=status,
            started_at=started_at,
            duration_ms=_web.elapsed(budget, start),
            hops=tuple(hops),
            final_origin=final_origin,
            final_status_code=final_status,
            redirect_outcome=redirect,
            downgrade=(
                any(
                    a.origin.startswith("https:") and b.origin.startswith("http:")
                    for a, b in zip(hops, hops[1:])
                )
                if any(hop.status_code in REDIRECT_CODES for hop in hops)
                else None
            ),
            error=problem,
        ), artifact

    @staticmethod
    def _artifact(
        probe_id: UUID,
        hop_id: UUID,
        origin: str,
        final: str,
        observed_at: datetime,
        response: httpx.Response,
        body: Body,
    ) -> HttpArtifact:
        raw = body.content
        kind = media_type(response.headers)
        assert raw is not None and kind in HTML_TYPES
        charset = _CHARSET.search(response.headers["content-type"])
        return _web.construct(
            HttpArtifact,
            artifact_id=uuid4(),
            probe_id=probe_id,
            hop_id=hop_id,
            requested_origin=origin,
            final_origin=final,
            observed_at=observed_at,
            status_code=response.status_code,
            content_type=cast('Literal["text/html", "application/xhtml+xml"]', kind),
            charset=charset[1].lower() if charset else None,
            bytes_base64=b64encode(raw).decode("ascii"),
            captured_bytes=len(raw),
            sha256=sha256(raw).hexdigest(),
            complete=body.outcome == "complete",
            truncated=body.outcome == "truncated",
            decoded_size=body.size,
        )
